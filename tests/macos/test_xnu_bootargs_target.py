import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / 'out/feeds/xnu-c465a9f8/pexpert/gen/bootargs.c'
DRIVER = ROOT / 'drivers/CheeseburgerUfs/NativeCheeseburgerUfs.cpp'
OWNER_MANIFEST_PATCH = ROOT / 'patches/xnu/offline-owner-boot-manifest.patch'
OWNER_MOUNT_PATCH = ROOT / 'patches/xnu/offline-owner-systemos-mount.patch'


def extract_definition(text, name):
    for match in re.finditer(rf'\b{name}\s*\(', text):
        brace = text.find('{', match.end())
        semicolon = text.find(';', match.end())
        if brace < 0 or (semicolon >= 0 and semicolon < brace):
            continue
        line_start = text.rfind('\n', 0, match.start()) + 1
        previous_line_start = text.rfind('\n', 0, max(0, line_start - 1)) + 1
        prefix = text[previous_line_start:line_start].strip()
        return_types = {'static boolean_t', 'boolean_t', 'static int', 'int'}
        if prefix not in return_types:
            continue
        start = previous_line_start
        break
    else:
        raise ValueError(f'definition not found: {name}')

    depth = 1
    index = brace + 1
    while depth:
        if text[index] == '{':
            depth += 1
        elif text[index] == '}':
            depth -= 1
        index += 1
    return text[start:index]


class TargetBootArgTests(unittest.TestCase):
    def test_driver_requires_forced_string_parser_and_untruncated_buffer(self):
        source = DRIVER.read_text(encoding='utf-8')
        self.assertIn('PE_parse_boot_arg_str("cufs"', source)
        self.assertNotIn('PE_parse_boot_argn("cufs"', source)
        self.assertRegex(source, r'char challengeNonce_\[\d+\] = \{\};')
        size = int(re.search(r'char challengeNonce_\[(\d+)\] = \{\};', source).group(1))
        self.assertGreater(size, 33)

    def test_ufs_start_uses_provider_device_memory_and_readonly_path_avoids_writes(self):
        source = DRIVER.read_text(encoding='utf-8')
        self.assertIn('IODeviceMemory *memory = provider != nullptr ? provider->getDeviceMemoryWithIndex(0) : nullptr;', source)
        self.assertNotIn('IODeviceMemory *memory = getDeviceMemoryWithIndex(0);', source)
        start_at = source.index('bool CheeseburgerUfs::start(IOService *provider)')
        stop_at = source.index('void CheeseburgerUfs::stop(IOService *provider)', start_at)
        start_body = source[start_at:stop_at]
        self.assertLess(start_body.index('if (readOnlyDiag_)'), start_body.index('else if (challengeEnabled_)'))
        diag_at = source.index('bool runReadOnlyDiagnostic()')
        marker = '\n    bool startTransport()'
        # Read-only diagnostic is defined after startTransport; stop at the public: marker that ends it.
        diag_end = source.index('\npublic:', diag_at)
        diag_body = source[diag_at:diag_end]
        self.assertIn('issueReadCapacity(', diag_body)
        self.assertGreaterEqual(diag_body.count('issueRead('), 2)
        self.assertNotIn('issueWrite(', diag_body)
        self.assertIn('void putBigEndian32(uint8_t *bytes, uint32_t value)', source)
        self.assertNotIn('putLittleEndian32', source)
        self.assertEqual(source.count('putBigEndian32(command + 12, kLogicalBlockBytes);'), 1)
        self.assertEqual(source.count('putBigEndian32(command + 12, transferBytes);'), 1)
        self.assertEqual(source.count('putBigEndian32(command + 12, 8);'), 1)
        self.assertIn('descriptor[0] = 0x11000000U | (direction << 25);', source)
    def test_ufs_readonly_block_media_publication_path(self):
        source = DRIVER.read_text(encoding='utf-8')
        self.assertIn('#include <IOKit/storage/IOBlockStorageDevice.h>', source)
        self.assertIn('class CheeseburgerUfs : public IOBlockStorageDevice', source)
        self.assertIn('OSDefineMetaClassAndStructors(CheeseburgerUfs, IOBlockStorageDevice)', source)
        self.assertIn('PE_parse_boot_argn("cufsroot"', source)
        self.assertIn('setProperty("ufs-root-storage-requested", rootStorageEnabled_);', source)
        self.assertIn('if (!configureRootStorage() || !readShngrootManifest())', source)
        self.assertEqual(source.count('registerService();'), 2)
        self.assertIn('if (buffer->getDirection() != kIODirectionIn)', source)
        self.assertIn('return kIOReturnNotWritable;', source)
        self.assertIn('*value = true;', source)
        self.assertIn('*value = capacityBlocks_ - 1;', source)
        self.assertIn('*present = online_;', source)
        self.assertIn('constexpr uint32_t kMaxReadBlocks = kDataBytes / kLogicalBlockBytes;', source)
        self.assertIn('putBigEndian32(command + 12, transferBytes);', source)
        self.assertIn('fillRead10(command + 16, block, count);', source)
        self.assertIn('issueReadBlocks(block + doneBlocks, chunk, ufs::kTargetLun)', source)
        self.assertIn('buffer->writeBytes(offset, dmaBytes_ + kDataOffset, bytes)', source)
        bindings = (ROOT / 'scripts/data/ios16-20g81-storage-bindings.S').read_text(encoding='utf-8')
        for symbol in (
            '__ZN20IOBlockStorageDeviceC2EPK11OSMetaClass',
            '__ZN20IOBlockStorageDeviceD2Ev',
            '__ZN20IOBlockStorageDevice10gMetaClassE',
            '__ZTV20IOBlockStorageDevice',
        ):
            self.assertIn('.globl ' + symbol, bindings)
            self.assertIn('.set ' + symbol + ', 0x', bindings)

    @unittest.skipUnless(SOURCE.is_file() and shutil.which('clang'), 'target XNU bootargs source and clang are required')
    def test_target_xnu_parser_nonce_forms(self):
        text = SOURCE.read_text(encoding='utf-8')
        functions = [
            'PE_parse_boot_argn_internal', 'PE_parse_boot_argn', 'PE_parse_boot_arg_str',
            'isargsep', 'argstrcpy', 'argstrcpy2', 'argnumcpy', 'getval',
        ]
        struct_start = text.index('struct i24 {')
        struct_end = text.index('};', struct_start) + 2
        extracted = text[struct_start:struct_end] + '\n\n' + '\n\n'.join(
            extract_definition(text, name) for name in functions
        )
        harness = r'''
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef int boolean_t;
typedef boolean_t (*argsep_func_t)(char);
#define NUM 0
#define STR 1
#define TRUE 1
#define FALSE 0
static boolean_t isargsep(char);
static int argstrcpy(char *, char *);
static int argstrcpy2(char *, char *, unsigned);
static int argnumcpy(long long, void *, unsigned);
static int getval(char *, long long *, argsep_func_t, boolean_t);
static boolean_t PE_parse_boot_argn_internal(char *, const char *, void *, int, boolean_t);
static char g_args[1024];
static char *PE_boot_args(void) { return g_args; }
__EXTRACTED__
int main(void) {
    const char *current = "79adf530968266d2f44a25e57de6e681";
    const char *all_digits = "12345678901234567890123456789012";
    const char *leading_zero_octal = "00000000123456701234567012345670";
    char a[65], b[65], long_value[65];
    snprintf(g_args, sizeof(g_args), "cpus=1 cufs=%s tail=1", current);
    memset(a, 0xcc, sizeof(a));
    if (!PE_parse_boot_argn("cufs", a, sizeof(a)) || memcmp(a, current, 33)) return 1;
    memset(a, 0xcc, sizeof(a));
    if (!PE_parse_boot_arg_str("cufs", a, sizeof(a)) || memcmp(a, current, 33)) return 2;
    snprintf(g_args, sizeof(g_args), "cufs=%s", all_digits);
    memset(a, 0xcc, sizeof(a)); memset(b, 0xcc, sizeof(b));
    if (!PE_parse_boot_argn("cufs", a, sizeof(a)) || !memcmp(a, all_digits, 33)) return 3;
    if (!PE_parse_boot_arg_str("cufs", b, sizeof(b)) || memcmp(b, all_digits, 33)) return 4;
    snprintf(g_args, sizeof(g_args), "cufs=%s", leading_zero_octal);
    memset(a, 0xcc, sizeof(a)); memset(b, 0xcc, sizeof(b));
    if (!PE_parse_boot_argn("cufs", a, sizeof(a)) || !memcmp(a, leading_zero_octal, 33)) return 5;
    if (!PE_parse_boot_arg_str("cufs", b, sizeof(b)) || memcmp(b, leading_zero_octal, 33)) return 6;
    snprintf(g_args, sizeof(g_args), "cufs=%sff", all_digits);
    memset(long_value, 0, sizeof(long_value));
    if (!PE_parse_boot_arg_str("cufs", long_value, sizeof(long_value)) || long_value[32] == 0) return 7;
    puts("PASS: target XNU parser handles current, leading-zero and all-digit nonce as forced strings");
    return 0;
}
'''.replace('__EXTRACTED__', extracted)
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'bootargs-target.c'
            binary = Path(directory) / 'bootargs-target'
            source.write_text(harness, encoding='utf-8')
            subprocess.run([
                shutil.which('clang'), '-std=c11', '-Wall', '-Wextra', '-Werror',
                str(source), '-o', str(binary)
            ], check=True, timeout=60)
            result = subprocess.run([str(binary)], capture_output=True, text=True, check=True, timeout=30)
            self.assertIn('PASS:', result.stdout)


    def test_ufs_root_media_diagnostic_is_gated_and_read_only(self):
        source = DRIVER.read_text(encoding='utf-8')
        self.assertIn('rootDiagnosticSeconds_ = rootStorage >= 2 ? rootStorage : 0;', source)
        self.assertIn('if (rootStorageEnabled_ && rootDiagnosticSeconds_ >= 2)', source)
        self.assertIn('kernel_thread_start(&rootMediaDiagnosticThread', source)
        self.assertIn('IOSleep(delaySeconds * 1000);', source)
        self.assertIn('classServiceCount("IOBlockStorageDriver")', source)
        self.assertIn('classServiceCount("AppleAPFSContainerScheme")', source)
        self.assertIn('rootUuidMediaCount()', source)
        self.assertIn('CUFSDIAG rq=%llu blks=%llu fail=%llu', source)
        self.assertIn('shng=%u/%u', source)
        self.assertIn('__atomic_fetch_add(&cheeseburger_ufs_media_requests', source)
        self.assertIn('static_cast<uint32_t>(kIOReturnNotWritable)', source)
        self.assertIn('if (buffer->getDirection() != kIODirectionIn)', source)

    def test_ufs_shngroot_windows_publish_as_block_devices(self):
        source = DRIVER.read_text(encoding='utf-8')
        self.assertIn('class CheeseburgerShngrootWindow : public IOBlockStorageDevice', source)
        self.assertIn('OSDefineMetaClassAndStructors(CheeseburgerShngrootWindow, IOBlockStorageDevice)', source)
        self.assertIn('parse_shngroot_manifest(manifest, userdataBytes, &shngroot_)', source)
        self.assertIn('SHA256_Init(&context);', source)
        self.assertIn('SHA256_Update(&context, manifest, ufs::kShngrootDigestOffset);', source)
        self.assertIn('static const char *const order[] = {"SystemOS", "OS"};', source)
        self.assertIn('OSTypeAlloc(CheeseburgerShngrootWindow)', source)
        self.assertIn('block->attach(this)', source)
        self.assertIn('block->start(this)', source)
        self.assertIn('kernel_thread_start(&CheeseburgerUfs::publishRootWindowsThread', source)
        self.assertIn('parent_->readWindowSectors(firstSector_ + block + done, chunk,', source)


    def test_ufs_exposes_gated_unverified_owner_volume_hooks(self):
        source = DRIVER.read_text(encoding='utf-8')
        for symbol in (
            'native_verified_block_root_authorized',
            'native_verified_block_volume_device',
            'native_verified_block_manifest_sha384',
        ):
            self.assertIn('int ' + symbol + '(', source)
        self.assertIn('PE_parse_boot_argn("cb-skip-cs"', source)
        self.assertIn('setProperty("ufs-unverified-root-allowed", gAllowUnverifiedRoot);', source)
        self.assertIn('entry->getProperty("SHNGROOTWindow")', source)
        self.assertIn('properties->setObject("UUID", wanted)', source)
        self.assertIn('media->getProperty("UUID")', source)
        self.assertIn('SHA384_Update(&context, tag, sizeof(tag));', source)
        self.assertIn('for (unsigned attempt = 0; attempt < 100; ++attempt)', source)
        self.assertIn('IOSleep(100);', source)
        self.assertIn('cheeseburger_ufs_owner_volume_scan_attempts', source)
        self.assertIn('cheeseburger_ufs_owner_volume_uuid_matches', source)


    def test_owner_boot_manifest_accepts_only_an_identical_preload(self):
        source = OWNER_MANIFEST_PATCH.read_text(encoding='utf-8')
        self.assertIn('bool storedMatches = stored && stored->getLength() == sizeof(digest)', source)
        self.assertIn('!memcmp(stored->getBytesNoCopy(), digest, sizeof(digest))', source)
        self.assertIn('if (stored) {', source)
        self.assertIn('if ((stored && !storedMatches) || (storedTag && (!tagMatches || !stored)))', source)
        self.assertIn('chosen->setProperty("owner-boot-manifest-domain", tag)', source)
        self.assertIn('IOGetBootManifestHash', source)


    def test_owner_union_sets_cache_dir_and_validates_primary_cache_file(self):
        source = OWNER_MOUNT_PATCH.read_text(encoding='utf-8')
        self.assertIn('DYLD_SHARED_CACHE_DIR=/System/Library/Caches/com.apple.dyld/', source)
        self.assertIn('DYLD_SHARED_CACHE_DIR=/private/preboot/System/Library/Caches/com.apple.dyld/', source)
        self.assertIn('const char *cache_file = "/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64";', source)
        self.assertIn('const char *cache_file = "/private/preboot/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64";', source)
        self.assertIn('vnode_mount(dyld_cache) != cache_mount', source)
        self.assertIn('dyld_cache_size < 0x60000', source)
        self.assertIn('error = 0xE009', source)
        self.assertIn('error = 0xE00A', source)


    def test_cheeseburger_uses_preboot_owner_carrier_instead_of_root_union(self):
        config = (ROOT / 'devices/cheeseburger/configs/cheeseburger_defconfig').read_text(encoding='utf-8')
        self.assertIn('CONFIG_XNU_OWNER_CACHE_CARRIER=y', config)
        self.assertIn('# CONFIG_XNU_OWNER_UNION_SYSTEMOS is not set', config)
        carrier = (ROOT / 'patches/xnu/offline-owner-cache-carrier.patch').read_text(encoding='utf-8')
        self.assertIn('const char *root_uuid = XNU_OWNER_ROOT_VOLUME_UUID;', carrier)
        self.assertIn('const char *cache_uuid = XNU_OWNER_CACHE_VOLUME_UUID;', carrier)
        self.assertIn('const char *directory = "/private/preboot/System/Library/Caches/com.apple.dyld";', carrier)


    def test_dyld_cache_diagnostics_cover_signature_and_shared_region(self):
        patch = (ROOT / 'devices/cheeseburger/patches/xnu/cheeseburger-dyld-cache-diag.patch').read_text(encoding='utf-8')
        for text in ('CBCACHE sign fail err=%d file=%s shift=%u page=%u limit=%x base=%lld',
                     'CBCACHE setup err=%d files=%u maps=%u carrier=%lu/%lu stage=%d rootdev=%x filedev=%x',
                     'CBCACHE vm map kr=%#x files=%u maps=%u carrier=%lu/%lu stage=%d rootdev=%x filedev=%x',
                     'native_owner_cache_carrier_stage = 5'):
            self.assertIn(text, patch)

    def test_dyld_preflight_diagnostics_cover_open_fcntl_and_mapping(self):
        series = (ROOT / 'devices/cheeseburger/patches/xnu/series').read_text(encoding='utf-8').splitlines()
        self.assertLess(series.index('cheeseburger-dyld-cache-diag.patch'),
                        series.index('cheeseburger-dyld-preflight-diag.patch'))
        patch = (ROOT / 'devices/cheeseburger/patches/xnu/cheeseburger-dyld-preflight-diag.patch').read_text(encoding='utf-8')
        for text in ('native_dyld_cache_probe_open(proc_t p, user_addr_t upath)',
                     'native_dyld_cache_probe_preboot_dir++',
                     'native_dyld_cache_probe_default_dir++',
                     'native_dyld_cache_probe_file_opens++',
                     'native_dyld_cache_probe_fcntl_calls++',
                     'CBCACHE fcntl err=%d stage=%d calls=%lu',
                     'CBCACHE sr kr=%#x files=%u maps=%u',
                     'native_dyld_cache_probe_blob_stage = 13',
                     '[C a=%lu p=%lu d=%lu f=%lu o=%d c=%lu e=%d b=%d s=%lu r=%d k=%lu q=%d]'):
            self.assertIn(text, patch)

if __name__ == '__main__':
    unittest.main()