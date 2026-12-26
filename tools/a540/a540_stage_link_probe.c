/* SPDX-License-Identifier: MIT */
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "compiler/air/air_module.h"
#include "compiler/air/nir_air.h"
#include "compiler/glsl_types.h"
#include "freedreno_dev_info.h"
#include "ir3/ir3.h"
#include "ir3/ir3_compiler.h"
#include "ir3/ir3_gallium.h"
#include "ir3/ir3_nir.h"
#include "nir.h"
#include "nir_builder.h"
#include "util/ralloc.h"

static void *read_file(const char *path, size_t *size)
{
   FILE *file = fopen(path, "rb");
   if (!file)
      return NULL;
   if (fseek(file, 0, SEEK_END)) {
      fclose(file);
      return NULL;
   }
   long length = ftell(file);
   if (length <= 0 || fseek(file, 0, SEEK_SET)) {
      fclose(file);
      return NULL;
   }
   void *data = malloc((size_t)length);
   if (!data || fread(data, 1, (size_t)length, file) != (size_t)length) {
      free(data);
      fclose(file);
      return NULL;
   }
   fclose(file);
   *size = (size_t)length;
   return data;
}

static struct ir3_shader_variant *
compile_air(struct ir3_compiler *compiler, const char *path, const char *expected_entry,
            gl_shader_stage expected_stage)
{
   size_t size = 0;
   void *bitcode = read_file(path, &size);
   if (!bitcode) {
      fprintf(stderr, "cannot read %s: %s\n", path, strerror(errno));
      return NULL;
   }
   struct air_constant_value *constants = NULL;
   unsigned num_constants = air_module_function_constants(NULL, bitcode, size, &constants);
   const struct air_to_nir_options options = {
      .constants = constants,
      .num_constants = num_constants,
      .library_wrapper = false,
   };
   struct air_shader_info info;
   const char *error = NULL;
   nir_shader *nir = air_to_nir(NULL, bitcode, size, NULL, &options,
                                ir3_get_compiler_options(compiler), &info, &error);
   free(bitcode);
   if (!nir) {
      fprintf(stderr, "AIR refusal for %s: %s\n", expected_entry, error ? error : "(no message)");
      return NULL;
   }
   if (nir->info.stage != expected_stage) {
      fprintf(stderr, "stage mismatch: expected %u, got %u\n", expected_stage, nir->info.stage);
      return NULL;
   }
   bool progress = false;
   NIR_PASS(progress, nir, nir_lower_system_values);
   NIR_PASS(progress, nir, nir_lower_compute_system_values, NULL);
   NIR_PASS(progress, nir, nir_lower_io, nir_var_shader_in | nir_var_shader_out,
            ir3_glsl_type_size, nir_lower_io_use_interpolated_input_intrinsics);
   nir_validate_shader(nir, "a540 after AIR lowering");
   const struct ir3_shader_nir_options lower_options = {0};
   ir3_nir_lower_io_to_temporaries(nir);
   ir3_finalize_nir(compiler, &lower_options, nir);
   nir_validate_shader(nir, "a540 after ir3 finalize");

   struct ir3_shader *shader = rzalloc_size(NULL, sizeof(*shader));
   shader->compiler = compiler;
   shader->type = nir->info.stage;
   shader->nir = nir;
   ir3_nir_post_finalize(shader);
   struct ir3_shader_variant *variant = rzalloc_size(shader, sizeof(*variant));
   variant->type = shader->type;
   variant->compiler = compiler;
   variant->key = (struct ir3_shader_key){0};
   variant->const_state = rzalloc_size(variant, sizeof(*variant->const_state));
   shader->variants = variant;
   shader->variant_count = 1;
   if (ir3_compile_shader_nir(compiler, shader, variant)) {
      fprintf(stderr, "ir3 compiler refused %s\n", expected_entry);
      return NULL;
   }
   variant->bin = ir3_shader_assemble(variant);
   if (!variant->bin) {
      fprintf(stderr, "ir3 assembler refused %s\n", expected_entry);
      return NULL;
   }
   return variant;
}

static int
find_output(const struct ir3_shader_variant *vs, unsigned slot)
{
   for (unsigned i = 0; i < vs->outputs_count; i++)
      if (vs->outputs[i].slot == slot)
         return (int)i;
   return -1;
}

static bool
check_stage_link(const struct ir3_shader_variant *vs, const struct ir3_shader_variant *fs,
                 int *missing_count)
{
   *missing_count = 0;
   for (unsigned i = 0; i < fs->inputs_count; i++) {
      if (fs->inputs[i].sysval || fs->inputs[i].slot == VARYING_SLOT_POS)
         continue;
      if (find_output(vs, fs->inputs[i].slot) < 0)
         (*missing_count)++;
   }
   return *missing_count == 0;
}

static void
print_entries(const struct ir3_shader_variant *variant)
{
   printf("{\"type\":%u,\"binary_bytes\":%u,\"code_dwords\":%u,"
          "\"max_reg\":%u,\"max_half_reg\":%u,\"constlen\":%u,\"instrlen\":%u,"
          "\"shared_size\":%u,\"outputs\":[",
          variant->type, variant->info.size, variant->info.sizedwords,
          variant->info.max_reg, variant->info.max_half_reg, variant->constlen,
          variant->instrlen, variant->shared_size);
   for (unsigned i = 0; i < variant->outputs_count; i++) {
      const struct ir3_shader_output *out = &variant->outputs[i];
      if (i)
         printf(",");
      printf("{\"slot\":%u,\"regid\":%u,\"half\":%s}", out->slot, out->regid,
             out->half ? "true" : "false");
   }
   printf("],\"inputs\":[");
   for (unsigned i = 0; i < variant->inputs_count; i++) {
      if (i)
         printf(",");
      printf("{\"slot\":%u,\"regid\":%u,\"compmask\":%u,\"inloc\":%u,"
             "\"sysval\":%s,\"bary\":%s,\"flat\":%s,\"half\":%s}",
             variant->inputs[i].slot, variant->inputs[i].regid,
             variant->inputs[i].compmask, variant->inputs[i].inloc,
             variant->inputs[i].sysval ? "true" : "false",
             variant->inputs[i].bary ? "true" : "false",
             variant->inputs[i].flat ? "true" : "false",
             variant->inputs[i].half ? "true" : "false");
   }
   printf("]}");
}

static int
query(const char *chip_text)
{
   char *end = NULL;
   uint64_t chip = strtoull(chip_text, &end, 0);
   if (!end || *end || chip == 0) {
      fprintf(stderr, "invalid chip id %s\n", chip_text);
      return 2;
   }
   const struct fd_dev_id id = {.gpu_id = 0, .chip_id = chip};
   const struct fd_dev_info *info = fd_dev_info_raw(&id);
   if (!info) {
      fprintf(stderr, "fd_dev_info_raw rejected 0x%llx\n", (unsigned long long)chip);
      return 3;
   }
   printf("{\"chip_id\":\"0x%08llx\",\"fd_dev_gen\":%u,\"gpu_id\":%u,\"name\":\"%s\","
          "\"chip\":%u,\"num_sp_cores\":%u,\"highest_bank_bit\":%u,"
          "\"tile_max_w\":%u,\"tile_max_h\":%u}\n",
          (unsigned long long)chip, fd_dev_gen(&id), fd_dev_gpu_id(&id),
          fd_dev_name(&id), info->chip, info->num_sp_cores,
          info->highest_bank_bit, info->tile_max_w, info->tile_max_h);
   return 0;
}

static int
link_air(const char *chip_text, const char *vs_path, const char *fs_path, const char *vs_name,
         const char *fs_name)
{
   char *end = NULL;
   uint64_t chip = strtoull(chip_text, &end, 0);
   if (!end || *end || chip == 0) {
      fprintf(stderr, "invalid chip id %s\n", chip_text);
      return 2;
   }
   const struct fd_dev_id id = {.gpu_id = 0, .chip_id = chip};
   const struct fd_dev_info *info = fd_dev_info_raw(&id);
   if (!info || fd_dev_gen(&id) != 5) {
      fprintf(stderr, "A540 target did not resolve to a gen5 fd_dev_info: 0x%llx\n",
              (unsigned long long)chip);
      return 3;
   }
   struct ir3_compiler_options options = { .disable_cache = true };
   struct ir3_compiler *compiler = ir3_compiler_create(NULL, &id, info, &options);
   if (!compiler) {
      fprintf(stderr, "ir3_compiler_create failed for 0x%llx\n", (unsigned long long)chip);
      return 4;
   }
   glsl_type_singleton_init_or_ref();
   struct ir3_shader_variant *vs = compile_air(compiler, vs_path, vs_name, MESA_SHADER_VERTEX);
   struct ir3_shader_variant *fs = compile_air(compiler, fs_path, fs_name, MESA_SHADER_FRAGMENT);
   if (!vs || !fs)
      return 5;
   int missing = 0;
   bool linked = check_stage_link(vs, fs, &missing);
   struct ir3_shader_linkage linkage = {0};
   ir3_link_shaders(&linkage, vs, fs, true);
   printf("{\"chip_id\":\"0x%08llx\",\"fd_dev_gen\":%u,\"gpu_id\":%u,\"name\":\"%s\","
          "\"vs\":", (unsigned long long)chip, fd_dev_gen(&id), fd_dev_gpu_id(&id), fd_dev_name(&id));
   print_entries(vs);
   printf(",\"fs\":");
   print_entries(fs);
   printf(",\"strict_inputs_have_vs_output\":%s,\"missing_vs_outputs\":%d,"
          "\"link\":{\"max_loc\":%u,\"cnt\":%u,\"primid_loc\":%u,\"viewid_loc\":%u,"
          "\"varmask\":[%u,%u,%u,%u],\"vars\":[",
          linked ? "true" : "false", missing, linkage.max_loc, linkage.cnt,
          linkage.primid_loc, linkage.viewid_loc, linkage.varmask[0], linkage.varmask[1],
          linkage.varmask[2], linkage.varmask[3]);
   for (unsigned i = 0; i < linkage.cnt; i++) {
      if (i)
         printf(",");
      printf("{\"slot\":%u,\"regid\":%u,\"compmask\":%u,\"loc\":%u}",
             linkage.var[i].slot, linkage.var[i].regid, linkage.var[i].compmask,
             linkage.var[i].loc);
   }
   printf("]}}\n");
   glsl_type_singleton_decref();
   return linked ? 0 : 6;
}

static void
usage(const char *program)
{
   fprintf(stderr,
           "usage:\n"
           "  %s --query CHIP_ID\n"
           "  %s --link CHIP_ID VS.bc FS.bc VS_NAME FS_NAME\n",
           program, program);
}

int
main(int argc, char **argv)
{
   if (argc == 3 && !strcmp(argv[1], "--query"))
      return query(argv[2]);
   if (argc == 7 && !strcmp(argv[1], "--link"))
      return link_air(argv[2], argv[3], argv[4], argv[5], argv[6]);
   usage(argv[0]);
   return 2;
}
