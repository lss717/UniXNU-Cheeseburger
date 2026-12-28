/* SPDX-License-Identifier: MIT */
#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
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
#include "nir/tgsi_to_nir.h"
#include "tgsi/tgsi_parse.h"
#include "tgsi/tgsi_text.h"
#include "util/bitset.h"
#include "util/ralloc.h"

struct fc_override {
   bool active;
   unsigned index;
   bool supplied;
   uint64_t bits;
   bool has_explicit_value;
   char mode[32];
};

struct compiled_air {
   struct ir3_shader_variant *variant;
   struct air_shader_info info;
   nir_shader *nir;
   struct air_constant_value *constants;
   unsigned num_constants;
   void *ralloc_ctx;
   struct fc_override override;
};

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

static bool set_error(char *error, size_t size, const char *text, const char *a,
                      const char *b)
{
   if (error && size)
      snprintf(error, size, text, a ? a : "", b ? b : "");
   return false;
}

static const char *canonical_name(const char *name, char *buffer, size_t size)
{
   if (!name)
      return "-";
   if (!strncmp(name, "generated(", 10)) {
      const char *p = name + 10;
      const char *digits = p;
      unsigned long length = 0;
      while (isdigit((unsigned char)*p)) {
         length = length * 10 + (unsigned long)(*p - '0');
         p++;
      }
      if (p != digits && length > 0 && length < size) {
         memcpy(buffer, p, length);
         buffer[length] = '\0';
         return buffer;
      }
   }
   return name;
}

static const char *stage_name(gl_shader_stage stage)
{
   switch (stage) {
   case MESA_SHADER_VERTEX: return "vertex";
   case MESA_SHADER_FRAGMENT: return "fragment";
   case MESA_SHADER_COMPUTE: return "kernel";
   default: return "other";
   }
}

static const char *resource_kind_name(enum air_resource_kind kind)
{
   switch (kind) {
   case AIR_RESOURCE_CONSTANT_BUFFER: return "constant_buffer";
   case AIR_RESOURCE_DEVICE_BUFFER: return "device_buffer";
   case AIR_RESOURCE_THREADGROUP_BUFFER: return "threadgroup_buffer";
   case AIR_RESOURCE_TEXTURE: return "texture";
   case AIR_RESOURCE_IMAGE: return "image";
   case AIR_RESOURCE_SAMPLER: return "sampler";
   default: return "unknown";
   }
}

static void json_string(const char *value)
{
   putchar('"');
   if (!value)
      value = "";
   for (const unsigned char *p = (const unsigned char *)value; *p; p++) {
      switch (*p) {
      case '"': fputs("\\\"", stdout); break;
      case '\\': fputs("\\\\", stdout); break;
      case '\n': fputs("\\n", stdout); break;
      case '\r': fputs("\\r", stdout); break;
      case '\t': fputs("\\t", stdout); break;
      default:
         if (*p < 0x20)
            printf("\\u%04x", *p);
         else
            putchar(*p);
      }
   }
   putchar('"');
}

static nir_variable *find_nir_variable(nir_shader *nir, nir_variable_mode mode,
                                       unsigned slot)
{
   nir_foreach_variable_with_modes(var, nir, mode) {
      if (var->data.location == slot)
         return var;
   }
   return NULL;
}

static bool validate_nir_interface(nir_shader *nir,
                                   const struct air_shader_info *info,
                                   gl_shader_stage stage, char *error,
                                   size_t error_size)
{
   nir_variable_mode mode = stage == MESA_SHADER_FRAGMENT ?
      nir_var_shader_in : nir_var_shader_out;

   for (unsigned i = 0; i < info->num_varyings; i++) {
      const struct air_varying *varying = &info->varyings[i];
      nir_variable *var = find_nir_variable(nir, mode, varying->slot);
      if (!var) {
         char slot[32];
         snprintf(slot, sizeof(slot), "%u", varying->slot);
         return set_error(error, error_size,
                          "AIR varying slot %s has no matching NIR variable%s",
                          slot, "");
      }
      unsigned components = glsl_get_vector_elements(var->type);
      if (components != varying->components) {
         char got[32], want[32];
         snprintf(got, sizeof(got), "%u", components);
         snprintf(want, sizeof(want), "%u", varying->components);
         return set_error(error, error_size,
                          "AIR varying width mismatch at slot %s: NIR %s", got, want);
      }
      char left[128], right[128];
      const char *air_name = canonical_name(varying->name, left, sizeof(left));
      const char *nir_name = canonical_name(var->name, right, sizeof(right));
      if (strcmp(air_name, nir_name)) {
         char slot[32];
         snprintf(slot, sizeof(slot), "%u", varying->slot);
         return set_error(error, error_size,
                          "AIR/NIR varying name mismatch at slot %s: %s", slot,
                          air_name);
      }
      if (stage == MESA_SHADER_FRAGMENT) {
         enum glsl_interp_mode expected = varying->flat ? INTERP_MODE_FLAT :
            varying->no_perspective ? INTERP_MODE_NOPERSPECTIVE : INTERP_MODE_SMOOTH;
         if (var->data.interpolation != expected) {
            snprintf(error, error_size,
                     "AIR interpolation flag differs from NIR at slot %u", varying->slot);
            return false;
         }
         if (!!var->data.centroid != varying->centroid ||
             !!var->data.sample != varying->sample)
            return set_error(error, error_size,
                             "AIR centroid/sample flag differs from NIR%s%s", "", "");
      }
   }
   return true;
}

static bool validate_nir_resources(nir_shader *nir,
                                    const struct air_shader_info *info,
                                    char *error, size_t error_size)
{
   for (unsigned i = 0; i < info->num_resources; i++) {
      const struct air_resource *resource = &info->resources[i];
      /* A module may expose two argument names which alias one Metal binding.
       * RenderBox#43 resolve_color_fragment does this for image index 0
       * (image_tex and packed_tex); NIR has one storage image at that
       * binding.  Validate existence and bounds, but do not turn an AIR
       * alias into a fabricated duplicate-binding failure. */
      switch (resource->kind) {
      case AIR_RESOURCE_CONSTANT_BUFFER:
         if (resource->index >= nir->info.num_ubos)
            return set_error(error, error_size, "AIR constant buffer is absent from NIR%s%s", "", "");
         break;
      case AIR_RESOURCE_DEVICE_BUFFER:
         if (resource->index >= nir->info.num_ssbos)
            return set_error(error, error_size, "AIR storage buffer is absent from NIR%s%s", "", "");
         break;
      case AIR_RESOURCE_TEXTURE:
         if (resource->index >= nir->info.num_textures ||
             !BITSET_TEST(nir->info.textures_used, resource->index))
            return set_error(error, error_size, "AIR texture is absent from NIR%s%s", "", "");
         break;
      case AIR_RESOURCE_IMAGE:
         if (resource->index >= nir->info.num_images ||
             !BITSET_TEST(nir->info.images_used, resource->index))
            return set_error(error, error_size, "AIR image is absent from NIR%s%s", "", "");
         break;
      case AIR_RESOURCE_SAMPLER:
         if (resource->index >= 32)
            return set_error(error, error_size, "AIR sampler index exceeds NIR capacity%s%s", "", "");
         break;
      case AIR_RESOURCE_THREADGROUP_BUFFER:
         break;
      }
   }
   return true;
}

static struct compiled_air *
compile_air(struct ir3_compiler *compiler, const char *path,
            const char *expected_entry, gl_shader_stage expected_stage,
            const struct fc_override *override, char *error, size_t error_size)
{
   size_t size = 0;
   void *bitcode = read_file(path, &size);
   if (!bitcode) {
      set_error(error, error_size, "cannot read bitcode %s%s", path, "");
      return NULL;
   }

   struct compiled_air *compiled = calloc(1, sizeof(*compiled));
   if (!compiled) {
      free(bitcode);
      set_error(error, error_size, "out of memory%s%s", "", "");
      return NULL;
   }
   compiled->ralloc_ctx = ralloc_context(NULL);
   compiled->num_constants = air_module_function_constants(compiled->ralloc_ctx,
                                                           bitcode, size,
                                                           &compiled->constants);
   if (override && override->active) {
      bool found = false;
      for (unsigned i = 0; i < compiled->num_constants; i++) {
         if (compiled->constants[i].index == override->index) {
            compiled->constants[i].bits = override->bits;
            compiled->constants[i].supplied = override->supplied;
            found = true;
            break;
         }
      }
      if (!found) {
         free(bitcode);
         set_error(error, error_size, "function constant override %s has no declared target%s",
                   override->mode, "");
         return NULL;
      }
      compiled->override = *override;
   }

   const struct air_to_nir_options options = {
      .constants = compiled->constants,
      .num_constants = compiled->num_constants,
      .library_wrapper = false,
   };
   struct air_shader_info info;
   const char *air_error = NULL;
   nir_shader *nir = air_to_nir(compiled->ralloc_ctx, bitcode, size, NULL, &options,
                                ir3_get_compiler_options(compiler), &info, &air_error);
   free(bitcode);
   if (!nir) {
      set_error(error, error_size, "AIR translation refused: %s%s", air_error, "");
      return NULL;
   }
   compiled->nir = nir;
   compiled->info = info;

   if (info.stage != expected_stage) {
      set_error(error, error_size, "AIR stage mismatch: got %s, expected %s",
                stage_name(info.stage), stage_name(expected_stage));
      return NULL;
   }
   if (!info.entry_point || strcmp(info.entry_point, expected_entry)) {
      set_error(error, error_size, "AIR entry name mismatch: got %s, expected %s",
                info.entry_point ? info.entry_point : "(null)", expected_entry);
      return NULL;
   }
   if (nir->info.stage != expected_stage) {
      set_error(error, error_size, "NIR stage differs from expected %s%s", stage_name(expected_stage), "");
      return NULL;
   }
   if (!validate_nir_interface(nir, &info, expected_stage, error, error_size))
      return NULL;
   if (!validate_nir_resources(nir, &info, error, error_size))
      return NULL;

   bool progress = false;
   NIR_PASS(progress, nir, nir_lower_system_values);
   NIR_PASS(progress, nir, nir_lower_compute_system_values, NULL);
   NIR_PASS(progress, nir, nir_lower_io, nir_var_shader_in | nir_var_shader_out,
            ir3_glsl_type_size, nir_lower_io_use_interpolated_input_intrinsics);
   (void)progress;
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
      set_error(error, error_size, "IR3 compiler refused %s%s", expected_entry, "");
      return NULL;
   }
   variant->bin = ir3_shader_assemble(variant);
   if (!variant->bin) {
      set_error(error, error_size, "IR3 assembler refused %s%s", expected_entry, "");
      return NULL;
   }
   compiled->variant = variant;
   return compiled;
}

static int find_info_varying(const struct air_shader_info *info, unsigned slot)
{
   for (unsigned i = 0; i < info->num_varyings; i++)
      if (info->varyings[i].slot == slot)
         return (int)i;
   return -1;
}

static unsigned
varying_base_type(const struct compiled_air *compiled, nir_variable_mode mode,
                  unsigned slot)
{
   nir_variable *var = find_nir_variable(compiled->nir, mode, slot);
   return var ? (unsigned)glsl_get_base_type(var->type) : 0xffffffffu;
}

static int find_ir3_output(const struct ir3_shader_variant *variant, unsigned slot)
{
   for (unsigned i = 0; i < variant->outputs_count; i++)
      if (variant->outputs[i].slot == slot)
         return (int)i;
   return -1;
}

static int find_ir3_input(const struct ir3_shader_variant *variant, unsigned slot)
{
   for (unsigned i = 0; i < variant->inputs_count; i++)
      if (!variant->inputs[i].sysval && variant->inputs[i].slot == slot)
         return (int)i;
   return -1;
}

static unsigned
component_count(unsigned mask)
{
   unsigned count = 0;
   while (mask) {
      count += mask & 1u;
      mask >>= 1;
   }
   return count;
}

static unsigned
component_last_bit(unsigned mask)
{
   unsigned last = 0;
   while (mask) {
      last++;
      mask >>= 1;
   }
   return last;
}

static unsigned
declared_component_mask(unsigned components)
{
   if (components == 0 || components > 4)
      return 0;
   return (1u << components) - 1u;
}

static bool check_stage_link(const struct compiled_air *vs,
                             const struct compiled_air *fs,
                             int *missing_count, char *error,
                             size_t error_size)
{
   *missing_count = 0;
   bool valid = true;
   for (unsigned i = 0; i < fs->info.num_varyings; i++) {
      const struct air_varying *fs_varying = &fs->info.varyings[i];
      int vs_info_index = find_info_varying(&vs->info, fs_varying->slot);
      int vs_output = find_ir3_output(vs->variant, fs_varying->slot);
      if (vs_info_index < 0 || vs_output < 0) {
         (*missing_count)++;
         if (valid)
            snprintf(error, error_size, "fragment varying slot %u has no vertex output",
                     fs_varying->slot);
         valid = false;
         continue;
      }
      const struct air_varying *vs_varying = &vs->info.varyings[vs_info_index];
      if (vs_varying->components != fs_varying->components) {
         if (valid) {
            snprintf(error, error_size, "slot %u: varying width mismatch (VS %u, FS %u)",
                     fs_varying->slot, vs_varying->components, fs_varying->components);
         }
         valid = false;
         continue;
      }
      unsigned vs_base = varying_base_type(vs, nir_var_shader_out, fs_varying->slot);
      unsigned fs_base = varying_base_type(fs, nir_var_shader_in, fs_varying->slot);
      if (vs_base != fs_base) {
         if (valid)
            snprintf(error, error_size,
                     "slot %u: varying base type mismatch (VS %u, FS %u)",
                     fs_varying->slot, vs_base, fs_base);
         valid = false;
         continue;
      }
      char vs_name[128], fs_name[128];
      const char *left = canonical_name(vs_varying->name, vs_name, sizeof(vs_name));
      const char *right = canonical_name(fs_varying->name, fs_name, sizeof(fs_name));
      if (strcmp(left, right)) {
         if (valid)
            snprintf(error, error_size, "slot %u: varying name mismatch (VS %s, FS %s)",
                     fs_varying->slot, left, right);
         valid = false;
         continue;
      }
      int fs_input = find_ir3_input(fs->variant, fs_varying->slot);
      if (fs_input < 0) {
         if (valid)
            snprintf(error, error_size, "slot %u: fragment IR3 input is missing", fs_varying->slot);
         valid = false;
         continue;
      }
      unsigned declared_mask = declared_component_mask(fs_varying->components);
      if (!declared_mask) {
         if (valid)
            snprintf(error, error_size, "slot %u: unsupported declared width %u",
                     fs_varying->slot, fs_varying->components);
         valid = false;
         continue;
      }
      unsigned compmask = fs->variant->inputs[fs_input].compmask;
      if (!compmask) {
         if (valid)
            snprintf(error, error_size, "slot %u: IR3 component mask is empty", fs_varying->slot);
         valid = false;
         continue;
      }
      if (compmask & ~declared_mask) {
         if (valid)
            snprintf(error, error_size,
                     "slot %u: IR3 component mask 0x%x exceeds declared mask 0x%x",
                     fs_varying->slot, compmask, declared_mask);
         valid = false;
         continue;
      }
      unsigned consumed = component_count(compmask);
      unsigned inloc = fs->variant->inputs[fs_input].inloc;
      if (inloc >= fs->variant->total_in || consumed > fs->variant->total_in - inloc) {
         if (valid)
            snprintf(error, error_size,
                     "slot %u: packed VPC range [%u,%u) exceeds total_in %u",
                     fs_varying->slot, inloc, inloc + consumed, fs->variant->total_in);
         valid = false;
         continue;
      }
      if (fs->variant->inputs[fs_input].flat != fs_varying->flat) {
         if (valid)
            snprintf(error, error_size, "slot %u: IR3 flat flag differs from AIR", fs_varying->slot);
         valid = false;
         continue;
      }
      if (fs_varying->no_perspective) {
         nir_variable *var = find_nir_variable(fs->nir, nir_var_shader_in, fs_varying->slot);
         if (!var || var->data.interpolation != INTERP_MODE_NOPERSPECTIVE) {
            if (valid)
               snprintf(error, error_size, "slot %u: no_perspective interpolation was lost", fs_varying->slot);
            valid = false;
         }
      }
   }

   if (valid) {
      bool *packed = calloc(fs->variant->total_in + 1u, sizeof(*packed));
      if (!packed) {
         snprintf(error, error_size, "out of memory while checking packed VPC ranges");
         return false;
      }
      for (unsigned i = 0; i < fs->info.num_varyings && valid; i++) {
         const struct air_varying *varying = &fs->info.varyings[i];
         int input = find_ir3_input(fs->variant, varying->slot);
         if (input < 0)
            continue;
         unsigned mask = fs->variant->inputs[input].compmask;
         unsigned consumed = component_count(mask);
         unsigned start = fs->variant->inputs[input].inloc;
         for (unsigned j = 0; j < consumed; j++) {
            if (packed[start + j]) {
               snprintf(error, error_size,
                        "slot %u: packed VPC range [%u,%u) overlaps another input",
                        varying->slot, start, start + consumed);
               valid = false;
               break;
            }
            packed[start + j] = true;
         }
      }
      free(packed);
   }
   return valid;
}

static void print_compiled_object(const struct compiled_air *compiled,
                                  bool include_binary)
{
   const struct ir3_shader_variant *variant = compiled->variant;
   printf("{\"entry\":");
   json_string(compiled->info.entry_point);
   printf(",\"stage\":\"%s\",\"binary_bytes\":%u,\"code_dwords\":%u,"
          "\"max_reg\":%d,\"max_half_reg\":%d,\"constlen\":%u,\"instrlen\":%u,"
          "\"shared_size\":%u,\"total_in\":%u,\"varying_in\":%u,"
          "\"vertex_attributes\":{\"count\":%u,\"read_mask\":%u},"
          "\"render_targets\":%u,\"fbfetch_targets\":%u,\"raster_order_groups\":%u,",
          stage_name(compiled->info.stage), variant->info.size, variant->info.sizedwords,
          (int)variant->info.max_reg, (int)variant->info.max_half_reg, variant->constlen,
          variant->instrlen, variant->shared_size, variant->total_in, variant->varying_in,
          compiled->info.num_vertex_attributes, compiled->info.vertex_attributes_read,
          compiled->info.num_render_targets, compiled->info.fbfetch_targets,
          compiled->info.raster_order_groups);
   printf("\"variant_flags\":{\"clip_mask\":%u,\"cull_mask\":%u,"
          "\"writes_pos\":%s,\"writes_psize\":%s,\"writes_smask\":%s,"
          "\"writes_viewport\":%s,\"writes_stencilref\":%s,"
          "\"writes_shading_rate\":%s,\"frag_face\":%s,\"color0_mrt\":%s,"
          "\"fragcoord_compmask\":%u,\"has_ssbo\":%s,\"need_pixlod\":%s,"
          "\"need_full_quad\":%s,\"need_driver_params\":%s,\"per_samp\":%s,"
          "\"mergedregs\":%s,\"branchstack\":%u,\"input_size\":%u,"
          "\"output_size\":%u,\"pvtmem_size\":%u,\"num_samp\":%u},",
          variant->clip_mask, variant->cull_mask,
          variant->writes_pos ? "true" : "false",
          variant->writes_psize ? "true" : "false",
          variant->writes_smask ? "true" : "false",
          variant->writes_viewport ? "true" : "false",
          variant->writes_stencilref ? "true" : "false",
          variant->writes_shading_rate ? "true" : "false",
          variant->frag_face ? "true" : "false",
          variant->color0_mrt ? "true" : "false",
          variant->fragcoord_compmask,
          variant->has_ssbo ? "true" : "false",
          variant->need_pixlod ? "true" : "false",
          variant->need_full_quad ? "true" : "false",
          variant->need_driver_params ? "true" : "false",
          variant->per_samp ? "true" : "false",
          variant->mergedregs ? "true" : "false",
          variant->branchstack, variant->input_size, variant->output_size,
          variant->pvtmem_size, variant->num_samp);
   if (include_binary) {
      printf("\"binary_words\":[");
      for (unsigned i = 0; i < variant->info.sizedwords; i++) {
         if (i)
            putchar(',');
         printf("%u", variant->bin[i]);
      }
      putchar(']');
      putchar(',');
   }

   printf("\"function_constants\":[");
   for (unsigned i = 0; i < compiled->num_constants; i++) {
      const struct air_constant_value *value = &compiled->constants[i];
      if (i)
         putchar(',');
      const bool overridden = compiled->override.active &&
         compiled->override.index == value->index;
      const char *provenance;
      if (overridden)
         provenance = value->supplied ?
            (value->bits ? "synthetic_nonzero_override" : "synthetic_zero_override") :
            "synthetic_missing_override";
      else
         provenance = value->supplied ?
            (value->bits ? "module_supplied_nonzero" : "module_supplied_zero") :
            "missing_defaulted_to_zero";
      printf("{\"index\":%u,\"bits\":%" PRIu64 ",\"supplied\":%s,\"provenance\":\"%s\"}",
             value->index, value->bits, value->supplied ? "true" : "false",
             provenance);
   }
   printf("],\"override\":");
   if (compiled->override.active) {
      printf("{\"index\":%u,\"mode\":\"%s\",\"bits\":%" PRIu64 ",\"supplied\":%s}",
             compiled->override.index, compiled->override.mode, compiled->override.bits,
             compiled->override.supplied ? "true" : "false");
   } else {
      printf("null");
   }

   printf(",\"resources\":[");
   for (unsigned i = 0; i < compiled->info.num_resources; i++) {
      const struct air_resource *resource = &compiled->info.resources[i];
      if (i)
         putchar(',');
      printf("{\"kind\":%u,\"kind_name\":\"%s\",\"index\":%u,\"size\":%u,"
             "\"read\":%s,\"write\":%s,\"ir_write\":%s,\"name\":",
             resource->kind, resource_kind_name(resource->kind), resource->index,
             resource->size, resource->read ? "true" : "false",
             resource->write ? "true" : "false", resource->ir_write ? "true" : "false");
      json_string(resource->name);
      putchar('}');
   }
   printf("],\"varyings\":[");
   for (unsigned i = 0; i < compiled->info.num_varyings; i++) {
      const struct air_varying *varying = &compiled->info.varyings[i];
      char canonical[128];
      nir_variable *var = find_nir_variable(compiled->nir,
            compiled->info.stage == MESA_SHADER_FRAGMENT ? nir_var_shader_in : nir_var_shader_out,
            varying->slot);
      if (i)
         putchar(',');
      printf("{\"name\":"); json_string(varying->name);
      printf(",\"canonical_name\":"); json_string(canonical_name(varying->name, canonical, sizeof(canonical)));
      printf(",\"slot\":%u,\"components\":%u,\"base_type\":%u,"
             "\"flat\":%s,\"centroid\":%s,\"sample\":%s,\"no_perspective\":%s}",
             varying->slot, varying->components, var ? (unsigned)glsl_get_base_type(var->type) : 0u,
             varying->flat ? "true" : "false", varying->centroid ? "true" : "false",
             varying->sample ? "true" : "false", varying->no_perspective ? "true" : "false");
   }
   printf("],\"notes\":[");
   for (unsigned i = 0; i < compiled->info.num_notes; i++) {
      if (i)
         putchar(',');
      json_string(compiled->info.notes[i]);
   }
   printf("],\"outputs\":[");
   for (unsigned i = 0; i < variant->outputs_count; i++) {
      const struct ir3_shader_output *out = &variant->outputs[i];
      if (i)
         putchar(',');
      printf("{\"slot\":%u,\"regid\":%u,\"half\":%s}", out->slot, out->regid,
             out->half ? "true" : "false");
   }
   printf("],\"inputs\":[");
   for (unsigned i = 0; i < variant->inputs_count; i++) {
      if (i)
         putchar(',');
      int info_index = find_info_varying(&compiled->info, variant->inputs[i].slot);
      unsigned declared = info_index >= 0 ?
         compiled->info.varyings[info_index].components : 0;
      unsigned consumed = component_count(variant->inputs[i].compmask);
      printf("{\"slot\":%u,\"regid\":%u,\"compmask\":%u,\"inloc\":%u,"
             "\"declared_components\":%u,\"consumed_components\":%u,"
             "\"packed_end\":%u,\"sysval\":%s,\"bary\":%s,"
             "\"flat\":%s,\"half\":%s}",
             variant->inputs[i].slot, variant->inputs[i].regid,
             variant->inputs[i].compmask, variant->inputs[i].inloc,
             declared, consumed, variant->inputs[i].inloc + consumed,
             variant->inputs[i].sysval ? "true" : "false",
             variant->inputs[i].bary ? "true" : "false",
             variant->inputs[i].flat ? "true" : "false",
             variant->inputs[i].half ? "true" : "false");
   }
   printf("]}");
}

static bool parse_stage(const char *text, gl_shader_stage *stage)
{
   if (!strcmp(text, "vertex"))
      *stage = MESA_SHADER_VERTEX;
   else if (!strcmp(text, "fragment"))
      *stage = MESA_SHADER_FRAGMENT;
   else if (!strcmp(text, "kernel") || !strcmp(text, "compute"))
      *stage = MESA_SHADER_COMPUTE;
   else
      return false;
   return true;
}

static bool parse_override(const char *text, struct fc_override *override)
{
   char *end = NULL;
   unsigned long index = strtoul(text, &end, 10);
   if (!end || *end != '=' || index > 0xfffffffful)
      return false;
   override->active = true;
   override->index = (unsigned)index;
   const char *mode = end + 1;
   if (!strcmp(mode, "missing")) {
      override->supplied = false;
      override->bits = 0;
      snprintf(override->mode, sizeof(override->mode), "missing");
   } else if (!strcmp(mode, "zero")) {
      override->supplied = true;
      override->bits = 0;
      snprintf(override->mode, sizeof(override->mode), "explicit_zero");
   } else if (!strcmp(mode, "one")) {
      override->supplied = true;
      override->bits = 1;
      snprintf(override->mode, sizeof(override->mode), "explicit_one");
   } else if (!strncmp(mode, "value:", 6)) {
      char *value_end = NULL;
      override->bits = strtoull(mode + 6, &value_end, 0);
      if (!value_end || *value_end)
         return false;
      override->supplied = true;
      snprintf(override->mode, sizeof(override->mode), "explicit_value");
   } else {
      return false;
   }
   return true;
}

static int query(const char *chip_text)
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

static int compile_command(const char *chip_text, const char *path,
                           const char *entry, const char *stage_text,
                           const char *override_text, bool include_binary,
                           bool disasm_only)
{
   char *end = NULL;
   uint64_t chip = strtoull(chip_text, &end, 0);
   if (!end || *end || chip == 0) {
      fprintf(stderr, "invalid chip id %s\n", chip_text);
      return 2;
   }
   gl_shader_stage stage;
   if (!parse_stage(stage_text, &stage)) {
      fprintf(stderr, "invalid stage %s\n", stage_text);
      return 2;
   }
   struct fc_override override = {0};
   if (override_text && !parse_override(override_text, &override)) {
      fprintf(stderr, "invalid function constant override %s\n", override_text);
      return 2;
   }
   const struct fd_dev_id id = {.gpu_id = 0, .chip_id = chip};
   const struct fd_dev_info *info = fd_dev_info_raw(&id);
   if (!info || fd_dev_gen(&id) != 5) {
      fprintf(stderr, "A540 target did not resolve to gen5: 0x%llx\n", (unsigned long long)chip);
      return 3;
   }
   struct ir3_compiler_options options = { .disable_cache = true };
   struct ir3_compiler *compiler = ir3_compiler_create(NULL, &id, info, &options);
   if (!compiler)
      return 4;
   glsl_type_singleton_init_or_ref();
   char error[512] = {0};
   struct compiled_air *compiled = compile_air(compiler, path, entry, stage,
                                                override_text ? &override : NULL,
                                                error, sizeof(error));
   if (!compiled) {
      fprintf(stderr, "%s\n", error);
      return 5;
   }
   if (disasm_only) {
      ir3_shader_disasm(compiled->variant, compiled->variant->bin, stdout);
   } else {
      print_compiled_object(compiled, include_binary);
      putchar('\n');
   }
   glsl_type_singleton_decref();
   return 0;
}


static int
nir_reference_command(const char *chip_text, const char *path,
                      const char *entry, const char *stage_text)
{
   char *end = NULL;
   uint64_t chip = strtoull(chip_text, &end, 0);
   if (!end || *end || chip == 0) {
      fprintf(stderr, "invalid chip id %s\n", chip_text);
      return 2;
   }
   gl_shader_stage stage;
   if (!parse_stage(stage_text, &stage)) {
      fprintf(stderr, "invalid stage %s\n", stage_text);
      return 2;
   }
   const struct fd_dev_id id = {.gpu_id = 0, .chip_id = chip};
   const struct fd_dev_info *info = fd_dev_info_raw(&id);
   if (!info || fd_dev_gen(&id) != 5) {
      fprintf(stderr, "A540 target did not resolve to gen5: 0x%llx\n",
              (unsigned long long)chip);
      return 3;
   }
   struct ir3_compiler_options options = { .disable_cache = true };
   struct ir3_compiler *compiler = ir3_compiler_create(NULL, &id, info, &options);
   if (!compiler)
      return 4;
   glsl_type_singleton_init_or_ref();

   size_t size = 0;
   char *text = read_file(path, &size);
   if (!text) {
      fprintf(stderr, "cannot read %s: %s\n", path, strerror(errno));
      return 2;
   }
   struct tgsi_token *tokens = calloc(65536, sizeof(*tokens));
   if (!tokens) {
      free(text);
      return 4;
   }
   if (!tgsi_text_translate(text, tokens, 65536)) {
      fprintf(stderr, "TGSI reference parse refused %s\n", path);
      free(tokens);
      free(text);
      return 5;
   }
   nir_shader *nir = tgsi_to_nir_noscreen(tokens, ir3_get_compiler_options(compiler));
   free(tokens);
   free(text);
   if (!nir) {
      fprintf(stderr, "TGSI reference translation refused %s\n", path);
      return 5;
   }
   nir->info.stage = stage;
   nir->info.name = ralloc_strdup(nir, entry);
   bool progress = false;
   NIR_PASS(progress, nir, nir_lower_system_values);
   NIR_PASS(progress, nir, nir_lower_compute_system_values, NULL);
   NIR_PASS(progress, nir, nir_lower_io, nir_var_shader_in | nir_var_shader_out,
            ir3_glsl_type_size, nir_lower_io_use_interpolated_input_intrinsics);
   (void)progress;
   const struct ir3_shader_nir_options lower_options = {0};
   ir3_nir_lower_io_to_temporaries(nir);
   ir3_finalize_nir(compiler, &lower_options, nir);

   struct ir3_shader *shader = rzalloc_size(NULL, sizeof(*shader));
   shader->compiler = compiler;
   shader->type = stage;
   shader->nir = nir;
   ir3_nir_post_finalize(shader);
   struct ir3_shader_variant *variant = rzalloc_size(shader, sizeof(*variant));
   variant->type = stage;
   variant->compiler = compiler;
   variant->key = (struct ir3_shader_key){0};
   variant->const_state = rzalloc_size(variant, sizeof(*variant->const_state));
   shader->variants = variant;
   shader->variant_count = 1;
   if (ir3_compile_shader_nir(compiler, shader, variant)) {
      fprintf(stderr, "IR3 compiler refused NIR reference %s\n", entry);
      glsl_type_singleton_decref();
      return 5;
   }
   variant->bin = ir3_shader_assemble(variant);
   if (!variant->bin) {
      fprintf(stderr, "IR3 assembler refused NIR reference %s\n", entry);
      glsl_type_singleton_decref();
      return 6;
   }
   printf("{\"entry\":"); json_string(entry);
   printf(",\"stage\":\"%s\",\"binary_bytes\":%u,\"code_dwords\":%u,"
          "\"max_reg\":%d,\"max_half_reg\":%d,\"constlen\":%u,\"instrlen\":%u,"
          "\"total_in\":%u,\"varying_in\":%u,\"binary_words\":[",
          stage_name(stage), variant->info.size, variant->info.sizedwords,
          (int)variant->info.max_reg, (int)variant->info.max_half_reg,
          variant->constlen, variant->instrlen, variant->total_in,
          variant->varying_in);
   for (unsigned i = 0; i < variant->info.sizedwords; i++) {
      if (i)
         putchar(',');
      printf("%u", variant->bin[i]);
   }
   printf("]}\n");
   glsl_type_singleton_decref();
   return 0;
}

static int link_air(const char *chip_text, const char *vs_path, const char *fs_path,
                    const char *vs_name, const char *fs_name)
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
      fprintf(stderr, "A540 target did not resolve to gen5: 0x%llx\n", (unsigned long long)chip);
      return 3;
   }
   struct ir3_compiler_options options = { .disable_cache = true };
   struct ir3_compiler *compiler = ir3_compiler_create(NULL, &id, info, &options);
   if (!compiler)
      return 4;
   glsl_type_singleton_init_or_ref();
   char error[512] = {0};
   struct compiled_air *vs = compile_air(compiler, vs_path, vs_name, MESA_SHADER_VERTEX,
                                          NULL, error, sizeof(error));
   if (!vs) {
      fprintf(stderr, "VS %s\n", error);
      return 5;
   }
   error[0] = '\0';
   struct compiled_air *fs = compile_air(compiler, fs_path, fs_name, MESA_SHADER_FRAGMENT,
                                          NULL, error, sizeof(error));
   if (!fs) {
      fprintf(stderr, "FS %s\n", error);
      return 5;
   }

   int missing = 0;
   char link_error[512] = {0};
   bool linked = check_stage_link(vs, fs, &missing, link_error, sizeof(link_error));
   struct ir3_shader_linkage linkage = {0};
   if (linked)
      ir3_link_shaders(&linkage, vs->variant, fs->variant, true);

   printf("{\"chip_id\":\"0x%08llx\",\"fd_dev_gen\":%u,\"gpu_id\":%u,\"name\":\"%s\",\"vs\":",
          (unsigned long long)chip, fd_dev_gen(&id), fd_dev_gpu_id(&id), fd_dev_name(&id));
   print_compiled_object(vs, false);
   printf(",\"fs\":");
   print_compiled_object(fs, false);
   printf(",\"strict_inputs_have_vs_output\":%s,\"missing_vs_outputs\":%d,\"first_error\":",
          linked ? "true" : "false", missing);
   if (linked)
      printf("null");
   else
      json_string(link_error[0] ? link_error : "stage-link precheck refused the pair");
   printf(",\"link\":{\"called\":%s,\"max_loc\":%u,\"cnt\":%u,"
          "\"primid_loc\":%u,\"viewid_loc\":%u,"
          "\"clip0_loc\":%u,\"clip1_loc\":%u,"
          "\"varmask\":[%u,%u,%u,%u],\"vars\":[",
          linked ? "true" : "false", linked ? linkage.max_loc : 0,
          linked ? linkage.cnt : 0, linked ? linkage.primid_loc : 255,
          linked ? linkage.viewid_loc : 255,
          linked ? linkage.clip0_loc : 255, linked ? linkage.clip1_loc : 255,
          linked ? linkage.varmask[0] : 0, linked ? linkage.varmask[1] : 0,
          linked ? linkage.varmask[2] : 0, linked ? linkage.varmask[3] : 0);
   if (linked) {
      for (unsigned i = 0; i < linkage.cnt; i++) {
         if (i)
            putchar(',');
         printf("{\"slot\":%u,\"regid\":%u,\"compmask\":%u,\"loc\":%u}",
                linkage.var[i].slot, linkage.var[i].regid, linkage.var[i].compmask,
                linkage.var[i].loc);
      }
   }
   printf("]}}\n");
   glsl_type_singleton_decref();
   return linked ? 0 : 6;
}

struct synthetic_spec {
   unsigned slot;
   unsigned components;
   unsigned compmask;
   unsigned inloc;
   unsigned regid;
};

struct synthetic_case {
   const char *name;
   unsigned input_count;
   struct synthetic_spec inputs[2];
   unsigned total_in;
   bool expected_accept;
};

static int link_synthetic(const char *chip_text)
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
      fprintf(stderr, "A540 target did not resolve to gen5: 0x%llx\n",
              (unsigned long long)chip);
      return 3;
   }

   static const struct synthetic_case cases[] = {
      {
         .name = "partial_0x3", .input_count = 1, .total_in = 5,
         .inputs = {{32, 4, 0x3, 2, 8}}, .expected_accept = true,
      },
      {
         .name = "sparse_0xb", .input_count = 1, .total_in = 5,
         .inputs = {{32, 4, 0xb, 1, 8}}, .expected_accept = true,
      },
      {
         .name = "multi_sparse_disjoint_packed", .input_count = 2,
         .total_in = 5, .expected_accept = true,
         .inputs = {{32, 4, 0xb, 0, 7}, {33, 3, 0x5, 3, 11}},
      },
      {
         .name = "reject_zero_mask", .input_count = 1, .total_in = 4,
         .inputs = {{32, 4, 0x0, 0, 8}}, .expected_accept = false,
      },
      {
         .name = "reject_mask_exceeds_declared", .input_count = 1,
         .total_in = 4, .inputs = {{32, 2, 0x5, 0, 8}},
         .expected_accept = false,
      },
      {
         .name = "reject_packed_overrun", .input_count = 1, .total_in = 5,
         .inputs = {{32, 4, 0xb, 3, 8}}, .expected_accept = false,
      },
      {
         .name = "reject_inloc_at_total_in", .input_count = 1, .total_in = 4,
         .inputs = {{32, 4, 0x1, 4, 8}}, .expected_accept = false,
      },
      {
         .name = "reject_packed_overlap", .input_count = 2, .total_in = 4,
         .inputs = {{32, 4, 0x3, 0, 7}, {33, 4, 0x1, 1, 10}},
         .expected_accept = false,
      },
   };

   glsl_type_singleton_init_or_ref();
   printf("{\"cases\":[");
   for (unsigned c = 0; c < ARRAY_SIZE(cases); c++) {
      const struct synthetic_case *test = &cases[c];
      nir_shader *vs_nir =
         nir_shader_create(NULL, MESA_SHADER_VERTEX, NULL, NULL);
      nir_shader *fs_nir =
         nir_shader_create(NULL, MESA_SHADER_FRAGMENT, NULL, NULL);
      struct compiled_air vs = {0}, fs = {0};
      struct ir3_shader_variant vs_variant = {0}, fs_variant = {0};
      struct air_varying vs_vars[2] = {{0}}, fs_vars[2] = {{0}};

      vs.variant = &vs_variant;
      vs.nir = vs_nir;
      vs.info.stage = MESA_SHADER_VERTEX;
      vs.info.entry_point = test->name;
      vs.info.num_varyings = test->input_count;
      vs.info.varyings = vs_vars;
      vs_variant.type = MESA_SHADER_VERTEX;

      fs.variant = &fs_variant;
      fs.nir = fs_nir;
      fs.info.stage = MESA_SHADER_FRAGMENT;
      fs.info.entry_point = test->name;
      fs.info.num_varyings = test->input_count;
      fs.info.varyings = fs_vars;
      fs_variant.type = MESA_SHADER_FRAGMENT;
      fs_variant.total_in = test->total_in;
      fs_variant.inputs_count = test->input_count;
      vs_variant.outputs_count = test->input_count;

      for (unsigned i = 0; i < test->input_count; i++) {
         const struct synthetic_spec *spec = &test->inputs[i];
         vs_vars[i] = (struct air_varying){
            .name = "synthetic", .slot = spec->slot,
            .components = spec->components, .flat = true,
         };
         fs_vars[i] = vs_vars[i];
         nir_variable *vs_var = nir_variable_create(
            vs_nir, nir_var_shader_out,
            glsl_vector_type(GLSL_TYPE_FLOAT, spec->components), "synthetic");
         nir_variable *fs_var = nir_variable_create(
            fs_nir, nir_var_shader_in,
            glsl_vector_type(GLSL_TYPE_FLOAT, spec->components), "synthetic");
         vs_var->data.location = spec->slot;
         vs_var->data.interpolation = INTERP_MODE_FLAT;
         fs_var->data.location = spec->slot;
         fs_var->data.interpolation = INTERP_MODE_FLAT;

         vs_variant.outputs[i].slot = spec->slot;
         vs_variant.outputs[i].regid = spec->regid;
         vs_variant.outputs[i].half = false;
         fs_variant.inputs[i].slot = spec->slot;
         fs_variant.inputs[i].compmask = spec->compmask;
         fs_variant.inputs[i].inloc = spec->inloc;
         fs_variant.inputs[i].bary = true;
         fs_variant.inputs[i].flat = true;
      }

      int missing = 0;
      char error[512] = {0};
      bool accepted = check_stage_link(&vs, &fs, &missing, error, sizeof(error));
      struct ir3_shader_linkage linkage = {0};
      if (accepted)
         ir3_link_shaders(&linkage, &vs_variant, &fs_variant, true);

      if (c)
         putchar(',');
      printf("{\"name\":\"%s\",\"expected_accept\":%s,\"accepted\":%s,"
             "\"reason\":",
             test->name, test->expected_accept ? "true" : "false",
             accepted ? "true" : "false");
      if (accepted)
         printf("null");
      else
         json_string(error[0] ? error : "precheck refused synthetic pair");
      printf(",\"total_in\":%u,\"missing_vs_outputs\":%d,\"inputs\":[",
             test->total_in, missing);
      for (unsigned i = 0; i < test->input_count; i++) {
         const struct synthetic_spec *spec = &test->inputs[i];
         unsigned consumed = component_count(spec->compmask);
         if (i)
            putchar(',');
         printf("{\"slot\":%u,\"declared_components\":%u,\"compmask\":%u,"
                "\"consumed_components\":%u,\"packed_start\":%u,"
                "\"packed_end\":%u,\"mesa_last_bit_span\":%u}",
                spec->slot, spec->components, spec->compmask, consumed,
                spec->inloc, spec->inloc + consumed,
                component_last_bit(spec->compmask));
      }
      printf("],\"link\":{\"called\":%s,\"max_loc\":%u,\"cnt\":%u,"
             "\"primid_loc\":%u,\"viewid_loc\":%u,"
             "\"varmask\":[%u,%u,%u,%u],\"vars\":[",
             accepted ? "true" : "false", accepted ? linkage.max_loc : 0,
             accepted ? linkage.cnt : 0,
             accepted ? linkage.primid_loc : 255,
             accepted ? linkage.viewid_loc : 255,
             accepted ? linkage.varmask[0] : 0,
             accepted ? linkage.varmask[1] : 0,
             accepted ? linkage.varmask[2] : 0,
             accepted ? linkage.varmask[3] : 0);
      if (accepted) {
         for (unsigned i = 0; i < linkage.cnt; i++) {
            if (i)
               putchar(',');
            printf("{\"slot\":%u,\"regid\":%u,\"compmask\":%u,\"loc\":%u}",
                   linkage.var[i].slot, linkage.var[i].regid,
                   linkage.var[i].compmask, linkage.var[i].loc);
         }
      }
      printf("]}}");

      ralloc_free(vs_nir);
      ralloc_free(fs_nir);
   }
   printf("]}\n");
   glsl_type_singleton_decref();
   return 0;
}

struct synthetic_stib_case {
   const char *name;
   unsigned gen;
   type_t type;
   bool src0_half;
   bool src1_half;
   bool src2_half;
   bool src3_half;
   bool expected_accept;
};

static const char *stib_type_name(type_t type)
{
   switch (type) {
   case TYPE_F16: return "f16";
   case TYPE_F32: return "f32";
   case TYPE_U16: return "u16";
   case TYPE_U32: return "u32";
   case TYPE_S16: return "s16";
   case TYPE_S32: return "s32";
   default: return "other";
   }
}

static int probe_stib_types(void)
{
   static const struct synthetic_stib_case cases[] = {
      { "a5_f16_src1_half", 5, TYPE_F16, false, true, false, false, true },
      { "a5_u16_src1_half", 5, TYPE_U16, false, true, false, false, true },
      { "a5_s16_src1_half", 5, TYPE_S16, false, true, false, false, true },
      { "a5_f16_src1_full", 5, TYPE_F16, false, false, false, false, false },
      { "a5_f32_src1_half", 5, TYPE_F32, false, true, false, false, false },
      { "a5_f16_src2_half", 5, TYPE_F16, false, true, true, false, false },
      { "a5_f16_src3_half", 5, TYPE_F16, false, true, false, true, false },
      { "a5_f16_src0_half", 5, TYPE_F16, true, true, false, false, false },
      { "a6_f16_src3_half", 6, TYPE_F16, false, false, false, true, true },
      { "a6_u16_src3_half", 6, TYPE_U16, false, false, false, true, true },
      { "a6_s16_src3_half", 6, TYPE_S16, false, false, false, true, true },
      { "a6_f16_src1_half_only", 6, TYPE_F16, false, true, false, false, false },
      { "a6_f16_src3_full", 6, TYPE_F16, false, false, false, false, false },
      { "a6_f16_src1_and_src3_half", 6, TYPE_F16, false, true, false, true, false },
   };

   printf("{\"cases\":[");
   for (unsigned i = 0; i < ARRAY_SIZE(cases); i++) {
      const struct synthetic_stib_case *test = &cases[i];
      struct ir3_compiler compiler = { .gen = test->gen };
      bool accepted = ir3_validate_stib_types(
         &compiler, test->type, test->src0_half, test->src1_half,
         test->src2_half, test->src3_half);
      if (i)
         putchar(',');
      printf("{\"name\":\"%s\",\"compiler_gen\":%u,\"type\":\"%s\","
             "\"src0_half\":%s,\"src1_half\":%s,\"src2_half\":%s,"
             "\"src3_half\":%s,\"expected_accept\":%s,\"accepted\":%s}",
             test->name, test->gen, stib_type_name(test->type),
             test->src0_half ? "true" : "false",
             test->src1_half ? "true" : "false",
             test->src2_half ? "true" : "false",
             test->src3_half ? "true" : "false",
             test->expected_accept ? "true" : "false",
             accepted ? "true" : "false");
   }
   printf("]}\n");
   return 0;
}

static void usage(const char *program)
{
   fprintf(stderr,
           "usage:\n"
           "  %s --query CHIP_ID\n"
           "  %s --compile CHIP_ID FILE.bc ENTRY STAGE [CONSTANT_INDEX=missing|zero|one|value:N]\n"
           "  %s --compile-binary CHIP_ID FILE.bc ENTRY STAGE [CONSTANT_INDEX=missing|zero|one|value:N]\n"
           "  %s --disasm CHIP_ID FILE.bc ENTRY STAGE [CONSTANT_INDEX=missing|zero|one|value:N]\n"
           "  %s --nir-reference CHIP_ID FILE.tgsi ENTRY STAGE\n"
           "  %s --link CHIP_ID VS.bc FS.bc VS_ENTRY FS_ENTRY\n",
           program, program, program, program, program, program);
}

int main(int argc, char **argv)
{
   if (argc == 3 && !strcmp(argv[1], "--query"))
      return query(argv[2]);
   if ((argc == 6 || argc == 7) && !strcmp(argv[1], "--compile"))
      return compile_command(argv[2], argv[3], argv[4], argv[5],
                             argc == 7 ? argv[6] : NULL, false, false);
   if ((argc == 6 || argc == 7) && !strcmp(argv[1], "--compile-binary"))
      return compile_command(argv[2], argv[3], argv[4], argv[5],
                             argc == 7 ? argv[6] : NULL, true, false);
   if ((argc == 6 || argc == 7) && !strcmp(argv[1], "--disasm"))
      return compile_command(argv[2], argv[3], argv[4], argv[5],
                             argc == 7 ? argv[6] : NULL, false, true);
   if (argc == 6 && !strcmp(argv[1], "--nir-reference"))
      return nir_reference_command(argv[2], argv[3], argv[4], argv[5]);
   if (argc == 7 && !strcmp(argv[1], "--link"))
      return link_air(argv[2], argv[3], argv[4], argv[5], argv[6]);
   if (argc == 3 && !strcmp(argv[1], "--link-synthetic"))
      return link_synthetic(argv[2]);
   if (argc == 2 && !strcmp(argv[1], "--stib-types"))
      return probe_stib_types();
   usage(argv[0]);
   return 2;
}
