#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include "CheeseburgerUfsProtocol.h"
#include "CheeseburgerModemManifest.h"
#include "CheeseburgerModemInspect.h"

namespace ufs = cheeseburger_ufs_protocol;
namespace modem = cheeseburger_ufs_modem_manifest;
namespace inspect = cheeseburger_ufs_modem_inspect;

#define CHECK(condition) do { \
	if (!(condition)) { \
		std::fprintf(stderr, "FAIL: %s:%d: %s\n", __FILE__, __LINE__, #condition); \
		return 1; \
	} \
} while (0)

static bool write_file(const std::string &path, const uint8_t *data, size_t bytes)
{
	std::ofstream out(path, std::ios::binary);
	out.write(reinterpret_cast<const char *>(data), static_cast<std::streamsize>(bytes));
	return out.good();
}

static void put_le16_local(uint8_t *bytes, uint16_t value)
{
	bytes[0] = static_cast<uint8_t>(value);
	bytes[1] = static_cast<uint8_t>(value >> 8);
}

static void put_gpt_name(uint8_t *entry, const char *name)
{
	for (size_t i = 0; name[i] != '\0' && i < ufs::kGptEntryNameBytes / 2U; ++i) {
		put_le16_local(entry + ufs::kGptEntryNameOffset + i * 2U,
		    static_cast<uint8_t>(name[i]));
	}
}

static void make_gpt_header(uint8_t *block, uint64_t my_lba, uint64_t alternate_lba,
    uint64_t entries_lba, uint32_t entries_crc, uint64_t last_usable)
{
	std::memset(block, 0, ufs::kTargetBlockBytes);
	std::memcpy(block, "EFI PART", 8);
	ufs::put_le32(block + 8, 0x00010000U);
	ufs::put_le32(block + 12, 92U);
	ufs::put_le32(block + 16, 0U);
	ufs::put_le32(block + 20, 0U);
	ufs::put_le64(block + 24, my_lba);
	ufs::put_le64(block + 32, alternate_lba);
	ufs::put_le64(block + 40, 6ULL);
	ufs::put_le64(block + 48, last_usable);
	for (unsigned i = 0; i < 16U; ++i) {
		block[ufs::kGptDiskGuidOffset + i] = static_cast<uint8_t>(0x10U + i);
	}
	ufs::put_le64(block + 72, entries_lba);
	ufs::put_le32(block + 80, ufs::kModemGptEntryCount);
	ufs::put_le32(block + 84, ufs::kModemGptEntrySize);
	ufs::put_le32(block + 88, entries_crc);
	ufs::put_le32(block + 16, ufs::crc32_bytes(block, 92U));
}

static void make_modem_gpt_entries(uint8_t *entries, bool duplicate_modem = false)
{
	std::memset(entries, 0, ufs::kModemGptEntryCount * ufs::kModemGptEntrySize);
	uint8_t *modem = entries + (ufs::kModemGptEntryIndex - 1U) * ufs::kModemGptEntrySize;
	for (unsigned i = 0; i < 16U; ++i) {
		modem[ufs::kGptEntryTypeGuidOffset + i] = static_cast<uint8_t>(0x20U + i);
		modem[ufs::kGptEntryUniqueGuidOffset + i] = static_cast<uint8_t>(0x40U + i);
	}
	ufs::put_le64(modem + ufs::kGptEntryFirstLbaOffset, 1802ULL);
	ufs::put_le64(modem + ufs::kGptEntryLastLbaOffset, 29961ULL);
	put_gpt_name(modem, "modem");

	if (duplicate_modem) {
		uint8_t *copy = entries + ufs::kModemGptEntryIndex * ufs::kModemGptEntrySize;
		std::memcpy(copy, modem, ufs::kModemGptEntrySize);
		for (unsigned i = 0; i < 16U; ++i) {
			copy[ufs::kGptEntryUniqueGuidOffset + i] ^= 0x5aU;
		}
	}
}

static void make_fat_boot(uint8_t *boot)
{
	std::memset(boot, 0, ufs::kTargetBlockBytes);
	boot[0] = 0xebU;
	boot[1] = 0x3cU;
	boot[2] = 0x90U;
	std::memcpy(boot + 3, "MSDOS5.0", 8);
	put_le16_local(boot + 11, 4096U);
	boot[13] = 4U;
	put_le16_local(boot + 14, 1U);
	boot[16] = 2U;
	put_le16_local(boot + 17, 512U);
	put_le16_local(boot + 19, 0U);
	boot[21] = 0xf8U;
	put_le16_local(boot + 22, 4U);
	put_le16_local(boot + 24, 63U);
	put_le16_local(boot + 26, 255U);
	ufs::put_le32(boot + 28, 0U);
	ufs::put_le32(boot + 32, 28160U);
	boot[510] = 0x55U;
	boot[511] = 0xaaU;
}

static void make_fat_entry(uint8_t *entry, const char *short_name, uint8_t attributes,
    uint16_t cluster, uint32_t size)
{
	std::memset(entry, 0, 32U);
	std::memcpy(entry, short_name, 11U);
	entry[11] = attributes;
	put_le16_local(entry + 20, 0U);
	put_le16_local(entry + 26, cluster);
	ufs::put_le32(entry + 28, size);
}

int main(int argc, char **argv)
{
	CHECK(argc == 2);
	const std::string out_dir = argv[1];
	const char nonce[] = "0123456789abcdef0123456789abcdef";
	const char wrong_nonce[] = "1123456789abcdef0123456789abcdef";
	const char build_id[] = "host-test-build";

	uint8_t challenge[ufs::kRecordBytes];
	ufs::build_challenge(challenge, 0x123456789abcdef0ULL, nonce);
	CHECK(ufs::challenge_valid(challenge, nonce, ufs::kTargetControllerBase, ufs::kTargetControllerBytes));
	CHECK(!ufs::challenge_valid(challenge, wrong_nonce, ufs::kTargetControllerBase, ufs::kTargetControllerBytes));
	CHECK(!ufs::challenge_valid(challenge, nonce, ufs::kTargetControllerBase + 0x1000, ufs::kTargetControllerBytes));
	CHECK(!ufs::challenge_valid(challenge, nonce, ufs::kTargetControllerBase, ufs::kTargetControllerBytes + 0x1000));

	uint8_t altered[ufs::kRecordBytes];
	std::memcpy(altered, challenge, sizeof(altered));
	ufs::put_le64(altered + ufs::kAbsoluteLbaOffset, ufs::kTargetMarkerLba - 1);
	ufs::finalize(altered);
	CHECK(!ufs::challenge_valid(altered, nonce, ufs::kTargetControllerBase, ufs::kTargetControllerBytes));

	std::memcpy(altered, challenge, sizeof(altered));
	std::memcpy(altered + ufs::kDeviceOffset, "not-oneplus5", 12);
	ufs::finalize(altered);
	CHECK(!ufs::challenge_valid(altered, nonce, ufs::kTargetControllerBase, ufs::kTargetControllerBytes));

	std::memcpy(altered, challenge, sizeof(altered));
	altered[ufs::kChecksumOffset] ^= 1;
	CHECK(!ufs::challenge_valid(altered, nonce, ufs::kTargetControllerBase, ufs::kTargetControllerBytes));

	std::memcpy(altered, challenge, sizeof(altered));
	altered[ufs::kChallengeUsedBytes] = 1;
	ufs::finalize(altered);
	CHECK(!ufs::challenge_valid(altered, nonce, ufs::kTargetControllerBase, ufs::kTargetControllerBytes));

	uint8_t response_zero[ufs::kRecordBytes];
	CHECK(ufs::build_response(response_zero, challenge, build_id, 0));
	CHECK(ufs::response_valid(response_zero, challenge, build_id, 0, false));
	CHECK(!ufs::response_valid(response_zero, challenge, build_id, ufs::kTopologyReturnStage, false));

	uint8_t response_topology[ufs::kRecordBytes];
	CHECK(ufs::build_response(response_topology, challenge, build_id, ufs::kTopologyReturnStage));
	CHECK(ufs::response_valid(response_topology, challenge, build_id, ufs::kTopologyReturnStage, true));

	std::memcpy(altered, response_topology, sizeof(altered));
	altered[ufs::kResponseNonceOffset] ^= 1;
	ufs::finalize(altered);
	CHECK(!ufs::response_valid(altered, challenge, build_id, ufs::kTopologyReturnStage, true));

	std::memcpy(altered, response_topology, sizeof(altered));
	ufs::put_le32(altered + ufs::kTopologyStageOffset, 0);
	ufs::finalize(altered);
	CHECK(!ufs::response_valid(altered, challenge, build_id, ufs::kTopologyReturnStage, true));
	CHECK(ufs::response_valid(altered, challenge, build_id, 0, false));


	uint8_t root[ufs::kShngrootManifestBytes] = {};
	std::memcpy(root, "SHNGROOT", 8);
	ufs::put_le32(root + 8, 1);
	ufs::put_le32(root + 12, 2);
	ufs::put_le64(root + 16, 0x400000);
	uint8_t *entry = root + ufs::kShngrootHeaderBytes;
	std::memcpy(entry, "OS", 2);
	ufs::put_le64(entry + 32, 0x100000);
	ufs::put_le64(entry + 40, 0x100000);
	ufs::put_le32(entry + 48, ufs::kShngrootWindowBlockBytes);
	ufs::put_le32(entry + 52, ufs::kShngrootWindowFlagReadOnly);
	entry += ufs::kShngrootEntryBytes;
	std::memcpy(entry, "SystemOS", 8);
	ufs::put_le64(entry + 32, 0x200000);
	ufs::put_le64(entry + 40, 0x100000);
	ufs::put_le32(entry + 48, ufs::kShngrootWindowBlockBytes);
	ufs::put_le32(entry + 52, ufs::kShngrootWindowFlagReadOnly);
	ufs::ShngrootManifest root_manifest;
	CHECK(ufs::parse_shngroot_manifest(root, 0x400000, &root_manifest));
	CHECK(root_manifest.version == 1);
	CHECK(root_manifest.count == 2);
	CHECK(root_manifest.window_count == 2);
	CHECK(std::strcmp(root_manifest.windows[0].name, "OS") == 0);
	CHECK(root_manifest.windows[0].offset == 0x100000);
	CHECK(root_manifest.windows[0].bytes == 0x100000);
	CHECK(std::strcmp(root_manifest.windows[1].name, "SystemOS") == 0);

	std::memcpy(altered, root, sizeof(root));
	altered[0] ^= 1;
	CHECK(!ufs::parse_shngroot_manifest(altered, 0x400000, &root_manifest));
	std::memcpy(altered, root, sizeof(root));
	ufs::put_le32(altered + 8, 3);
	CHECK(!ufs::parse_shngroot_manifest(altered, 0x400000, &root_manifest));
	std::memcpy(altered, root, sizeof(root));
	ufs::put_le64(altered + ufs::kShngrootHeaderBytes + 32, 0x100001);
	CHECK(!ufs::parse_shngroot_manifest(altered, 0x400000, &root_manifest));
	std::memcpy(altered, root, sizeof(root));
	ufs::put_le64(altered + ufs::kShngrootHeaderBytes + 40, 0x400000);
	CHECK(!ufs::parse_shngroot_manifest(altered, 0x400000, &root_manifest));
	std::memcpy(altered, root, sizeof(root));
	altered[ufs::kShngrootHeaderBytes + 1] = 0x7f;
	CHECK(!ufs::parse_shngroot_manifest(altered, 0x400000, &root_manifest));
	std::memcpy(altered, root, sizeof(root));
	ufs::put_le32(altered + ufs::kShngrootHeaderBytes + 48, 4096);
	ufs::put_le32(altered + ufs::kShngrootHeaderBytes + 52, 3);
	CHECK(ufs::parse_shngroot_manifest(altered, 0x400000, &root_manifest));
	CHECK(root_manifest.window_count == 1);
	CHECK(std::strcmp(root_manifest.windows[0].name, "SystemOS") == 0);

	CHECK(modem::kFileCount == 25U);
	CHECK(modem::kTotalBytes == 56674141ULL);
	CHECK(modem::kMaxFileBytes == 18860848U);
	CHECK(std::strlen(modem::kCanonicalManifestSha256) == 64U);
	uint64_t manifest_bytes = 0ULL;
	uint32_t manifest_max = 0U;
	for (uint32_t i = 0; i < modem::kFileCount; ++i) {
		CHECK(std::strncmp(modem::kFiles[i].name, "MODEM.B", 7) == 0);
		CHECK(std::strlen(modem::kFiles[i].short_name) == 11U);
		CHECK(modem::kFiles[i].size != 0U);
		manifest_bytes += modem::kFiles[i].size;
		if (modem::kFiles[i].size > manifest_max) {
			manifest_max = modem::kFiles[i].size;
		}
		for (uint32_t j = 0; j < i; ++j) {
			CHECK(std::strcmp(modem::kFiles[i].name, modem::kFiles[j].name) != 0);
			CHECK(std::strcmp(modem::kFiles[i].short_name, modem::kFiles[j].short_name) != 0);
		}
	}
	CHECK(manifest_bytes == modem::kTotalBytes);
	CHECK(manifest_max == modem::kMaxFileBytes);
	CHECK(modem::kFiles[0].program_header_index == 2U);
	CHECK(modem::kFiles[0].mem_size == 12288U);
	CHECK(modem::kFiles[10].program_header_index == 12U);
	CHECK(modem::kFiles[10].mem_size == 18862080U);
	CHECK(modem::kFiles[24].program_header_index == 28U);
	CHECK(inspect::kAuxiliaryFileCount == 5U);
	CHECK(std::strcmp(inspect::kAuxiliaryFiles[inspect::kAuxiliaryMbaIndex].name,
	    "MBA.MBN") == 0);
	CHECK(inspect::kAuxiliaryFiles[inspect::kAuxiliaryMbaIndex].size == 230056U);
	CHECK(inspect::kAuxiliaryFiles[inspect::kAuxiliaryMdtIndex].size == 8412U);
	CHECK(inspect::kAuxiliaryFiles[inspect::kAuxiliaryB00Index].size == 1012U);
	CHECK(inspect::kAuxiliaryFiles[inspect::kAuxiliaryB01Index].size == 7400U);
	CHECK(inspect::kAuxiliaryFiles[inspect::kAuxiliaryWlanIndex].size == 3388504U);
	CHECK(inspect::kB14ManifestIndex == 12U && inspect::kB14ProgramHeaderIndex == 14U);
	CHECK(inspect::kOfflineB14Size == 1188U && inspect::kB14PrefixSize == 1188U);
	CHECK(inspect::kOfflineMdtPh14Filesz == 1188U &&
	    inspect::kOfflineMdtPh14Memsz == 1188U);
	CHECK(inspect::kOfflineB14Prefix1188Sha256[0] == 0x85U &&
	    inspect::kOfflineB14Prefix1188Sha256[31] == 0xdaU);
	CHECK(inspect::kOfflineB14FullSha256[0] == 0x85U &&
	    inspect::kOfflineB14FullSha256[31] == 0xdaU);
	CHECK(std::strcmp(modem::kFiles[0].name, "MODEM.B02") == 0);
	CHECK(modem::kFiles[0].size == 8496U);
	CHECK(modem::kFiles[0].sha256[0] == 0x37U && modem::kFiles[0].sha256[31] == 0xaaU);
	CHECK(std::strcmp(modem::kFiles[12].name, "MODEM.B14") == 0);
	CHECK(modem::kFiles[12].size == 1188U && modem::kFiles[12].mem_size == 1188U);
	CHECK(modem::kFiles[12].sha256[0] == 0x85U && modem::kFiles[12].sha256[31] == 0xdaU);
	CHECK(std::strcmp(modem::kFiles[14].name, "MODEM.B17") == 0);
	CHECK(modem::kFiles[14].size == 15683641U && modem::kFiles[14].mem_size == 31154176U);
	CHECK(modem::kFiles[14].sha256[0] == 0x43U && modem::kFiles[14].sha256[31] == 0xd9U);
	CHECK(std::strcmp(modem::kFiles[10].name, "MODEM.B12") == 0);
	CHECK(modem::kFiles[10].size == 18860848U);
	CHECK(modem::kFiles[10].sha256[0] == 0xf1U && modem::kFiles[10].sha256[31] == 0xadU);
	CHECK(std::strcmp(modem::kFiles[24].name, "MODEM.B28") == 0);
	CHECK(modem::kFiles[24].size == 429824U);
	CHECK(modem::kFiles[24].sha256[0] == 0xf8U && modem::kFiles[24].sha256[31] == 0xfeU);

	uint32_t cluster_count = 0U;
	CHECK(ufs::fat16_cluster_count_for_size(1U, 16384U, &cluster_count));
	CHECK(cluster_count == 1U);
	CHECK(ufs::fat16_cluster_count_for_size(16384U, 16384U, &cluster_count));
	CHECK(cluster_count == 1U);
	CHECK(ufs::fat16_cluster_count_for_size(16385U, 16384U, &cluster_count));
	CHECK(cluster_count == 2U);
	CHECK(!ufs::fat16_cluster_count_for_size(0U, 16384U, &cluster_count));
	CHECK(!ufs::fat16_cluster_count_for_size(1U, 0U, &cluster_count));

	uint8_t fat_table[16384] = {};
	put_le16_local(fat_table + 2U * 2U, 3U);
	put_le16_local(fat_table + 3U * 2U, 0xffffU);
	put_le16_local(fat_table + 4U * 2U, 0U);
	put_le16_local(fat_table + 5U * 2U, 0xfff7U);
	put_le16_local(fat_table + 6U * 2U, 0xfff0U);
	uint32_t next_cluster = 0U;
	bool eoc = false;
	CHECK(ufs::fat16_table_next_cluster(fat_table, sizeof(fat_table), 2U,
	    &next_cluster, &eoc));
	CHECK(next_cluster == 3U && !eoc);
	CHECK(ufs::fat16_table_next_cluster(fat_table, sizeof(fat_table), 3U,
	    &next_cluster, &eoc));
	CHECK(eoc);
	CHECK(!ufs::fat16_table_next_cluster(fat_table, sizeof(fat_table), 4U,
	    &next_cluster, &eoc));
	CHECK(!ufs::fat16_table_next_cluster(fat_table, sizeof(fat_table), 5U,
	    &next_cluster, &eoc));
	CHECK(!ufs::fat16_table_next_cluster(fat_table, sizeof(fat_table), 6U,
	    &next_cluster, &eoc));
	CHECK(!ufs::fat16_table_next_cluster(fat_table, sizeof(fat_table), 1U,
	    &next_cluster, &eoc));
	CHECK(!ufs::fat16_table_next_cluster(fat_table, 2U, 2U,
	    &next_cluster, &eoc));

	uint8_t gpt_entries[ufs::kModemGptEntryCount * ufs::kModemGptEntrySize];
	uint8_t primary_header[ufs::kTargetBlockBytes];
	uint8_t backup_header[ufs::kTargetBlockBytes];
	make_modem_gpt_entries(gpt_entries);
	const uint32_t entries_crc = ufs::crc32_bytes(gpt_entries, sizeof(gpt_entries));
	make_gpt_header(primary_header, 1ULL, 32767ULL, 2ULL, entries_crc, 32762ULL);
	make_gpt_header(backup_header, 32767ULL, 1ULL, 32763ULL, entries_crc, 32762ULL);
	ufs::GptHeader primary_gpt = {};
	ufs::GptHeader backup_gpt = {};
	CHECK(ufs::gpt_parse_header(primary_header, sizeof(primary_header), &primary_gpt));
	CHECK(ufs::gpt_parse_header(backup_header, sizeof(backup_header), &backup_gpt));
	CHECK(ufs::gpt_headers_form_verified_pair(primary_gpt, backup_gpt, 32768ULL, 4096U));
	ufs::GptModemEntry modem_entry = {};
	CHECK(ufs::gpt_entries_verify_and_find_modem(gpt_entries, sizeof(gpt_entries),
	    primary_gpt, &modem_entry));
	CHECK(modem_entry.index == ufs::kModemGptEntryIndex);
	CHECK(modem_entry.first_lba == 1802ULL);
	CHECK(modem_entry.last_lba == 29961ULL);

	uint8_t damaged_header[ufs::kTargetBlockBytes];
	std::memcpy(damaged_header, backup_header, sizeof(damaged_header));
	damaged_header[24] ^= 1U;
	CHECK(!ufs::gpt_parse_header(damaged_header, sizeof(damaged_header), &backup_gpt));

	uint8_t duplicate_entries[sizeof(gpt_entries)];
	make_modem_gpt_entries(duplicate_entries, true);
	ufs::GptHeader duplicate_gpt = primary_gpt;
	duplicate_gpt.entries_crc = ufs::crc32_bytes(duplicate_entries, sizeof(duplicate_entries));
	CHECK(!ufs::gpt_entries_verify_and_find_modem(duplicate_entries,
	    sizeof(duplicate_entries), duplicate_gpt, &modem_entry));

	uint8_t shifted_entries[sizeof(gpt_entries)];
	std::memcpy(shifted_entries, gpt_entries, sizeof(shifted_entries));
	uint8_t *shifted_modem = shifted_entries +
	    (ufs::kModemGptEntryIndex - 1U) * ufs::kModemGptEntrySize;
	ufs::put_le64(shifted_modem + ufs::kGptEntryFirstLbaOffset, 1803ULL);
	ufs::GptHeader shifted_gpt = primary_gpt;
	shifted_gpt.entries_crc = ufs::crc32_bytes(shifted_entries, sizeof(shifted_entries));
	CHECK(!ufs::gpt_entries_verify_and_find_modem(shifted_entries,
	    sizeof(shifted_entries), shifted_gpt, &modem_entry));

	uint8_t boot[ufs::kTargetBlockBytes];
	make_fat_boot(boot);
	ufs::Fat16Geometry fat = {};
	CHECK(ufs::fat16_parse_modem_bpb(boot, sizeof(boot), ufs::kModemPartitionBlocks, &fat));
	CHECK(fat.bytes_per_sector == 4096U);
	CHECK(fat.sectors_per_cluster == 4U);
	CHECK(fat.root_dir_sectors == 4U);
	CHECK(fat.root_dir_start_sector == 9U);
	CHECK(fat.first_data_sector == 13U);
	CHECK(fat.data_clusters == 7036U);
	uint64_t cluster_lba = 0;
	CHECK(ufs::fat16_cluster_lba(fat, ufs::kModemPartitionFirstLba, 6792U, &cluster_lba));
	CHECK(cluster_lba == 28975ULL);
	CHECK(ufs::fat16_cluster_lba(fat, ufs::kModemPartitionFirstLba, 6793U, &cluster_lba));
	CHECK(cluster_lba == 28979ULL);

	boot[32] ^= 1U;
	CHECK(!ufs::fat16_parse_modem_bpb(boot, sizeof(boot), ufs::kModemPartitionBlocks, &fat));
	make_fat_boot(boot);

	uint8_t root_dir[ufs::kModemFatRootDirSectors * ufs::kTargetBlockBytes] = {};
	make_fat_entry(root_dir, ufs::kModemVerInfoShortName, 0x10U, 6792U, 0U);
	ufs::Fat16Entry found_entry = {};
	CHECK(ufs::fat16_find_unique_short_entry(root_dir, sizeof(root_dir),
	    ufs::kModemVerInfoShortName, &found_entry));
	CHECK(found_entry.first_cluster == 6792U);
	CHECK((found_entry.attributes & 0x10U) != 0U);

	ufs::Fat16Entry candidate = {};
	candidate.attributes = 0x20U;
	candidate.first_cluster = 2860U;
	candidate.size = 1196U;
	CHECK(ufs::fat16_target_metadata_failure_mask(candidate, 1196U, 7036U) == 0U);
	candidate.attributes = 0x30U;
	CHECK(ufs::fat16_target_metadata_failure_mask(candidate, 1196U, 7036U) == 1U);
	candidate.attributes = 0x20U;
	candidate.size = 1197U;
	CHECK(ufs::fat16_target_metadata_failure_mask(candidate, 1196U, 7036U) == 2U);
	candidate.size = 1196U;
	candidate.first_cluster = 0U;
	CHECK(ufs::fat16_target_metadata_failure_mask(candidate, 1196U, 7036U) == 4U);
	candidate.first_cluster = 7037U;
	CHECK(ufs::fat16_target_metadata_failure_mask(candidate, 1196U, 7036U) == 0U);
	candidate.first_cluster = 7038U;
	CHECK(ufs::fat16_target_metadata_failure_mask(candidate, 1196U, 7036U) == 4U);
	candidate.attributes = 0x30U;
	candidate.size = 1U;
	CHECK(ufs::fat16_target_metadata_failure_mask(candidate, 1196U, 7036U) == 7U);

	uint8_t scan_dir[ufs::kModemFatRootDirSectors * ufs::kTargetBlockBytes] = {};
	make_fat_entry(scan_dir, "MODEM   B14", 0x20U, 2860U, 1188U);
	make_fat_entry(scan_dir + 32U, "MODEM   B14", 0x20U, 2861U, 1188U);
	ufs::Fat16DirectoryMatch scan = {};
	CHECK(ufs::fat16_scan_short_name(scan_dir, sizeof(scan_dir), "MODEM   B14", &scan));
	CHECK(scan.count == 2U);
	CHECK(scan.first.attributes == 0x20U);
	CHECK(scan.first.first_cluster == 2860U);
	CHECK(scan.first.size == 1188U);
	CHECK(!scan.high_cluster_nonzero);
	make_fat_entry(scan_dir + 64U, "OTHER   BIN", 0x20U, 1U, 1U);
	CHECK(ufs::fat16_scan_short_name(scan_dir, sizeof(scan_dir), "MISSING BIN", &scan));
	CHECK(scan.count == 0U);
	put_le16_local(scan_dir + 32U + 20U, 1U);
	CHECK(ufs::fat16_scan_short_name(scan_dir, sizeof(scan_dir), "MODEM   B14", &scan));
	CHECK(scan.count == 2U && scan.high_cluster_nonzero);
	CHECK(!ufs::fat16_scan_short_name(scan_dir, 31U, "MODEM   B14", &scan));

	uint8_t cross_chunk[32] = {};
	make_fat_entry(cross_chunk, "MODEM   B14", 0x20U, 2860U, 1188U);
	ufs::Fat16DirectoryMatch first_chunk = {};
	ufs::Fat16DirectoryMatch second_chunk = {};
	CHECK(ufs::fat16_scan_short_name(cross_chunk, sizeof(cross_chunk),
	    "MODEM   B14", &first_chunk));
	CHECK(ufs::fat16_scan_short_name(cross_chunk, sizeof(cross_chunk),
	    "MODEM   B14", &second_chunk));
	CHECK(first_chunk.count == 1U && second_chunk.count == 1U);
	CHECK(first_chunk.count + second_chunk.count == 2U);
	make_fat_entry(cross_chunk, "MODEM   B14", 0x20U, 2860U, 1196U);
	CHECK(ufs::fat16_scan_short_name(cross_chunk, sizeof(cross_chunk),
	    "MODEM   B14", &first_chunk));
	CHECK(first_chunk.first.size == 1196U);
	make_fat_entry(cross_chunk, "MODEM   B14", 0x20U, 2860U, 1188U);
	CHECK(ufs::fat16_scan_short_name(cross_chunk, sizeof(cross_chunk),
	    "MODEM   B14", &first_chunk));
	CHECK(first_chunk.first.size == 1188U);
	ufs::Fat16Entry size_candidate = first_chunk.first;
	CHECK(ufs::fat16_target_metadata_failure_mask(size_candidate, 1196U, 7036U) == 2U);
	size_candidate.size = 1196U;
	CHECK(ufs::fat16_target_metadata_failure_mask(size_candidate, 1196U, 7036U) == 0U);

	uint8_t shape_fat[16384] = {};
	put_le16_local(shape_fat + 2U * 2U, 3U);
	put_le16_local(shape_fat + 3U * 2U, 0xfff8U);
	CHECK(ufs::fat16_chain_shape_valid(shape_fat, sizeof(shape_fat), 2U, 2U, 7036U));
	put_le16_local(shape_fat + 2U * 2U, 0xfff8U);
	CHECK(!ufs::fat16_chain_shape_valid(shape_fat, sizeof(shape_fat), 2U, 2U, 7036U));
	put_le16_local(shape_fat + 2U * 2U, 2U);
	put_le16_local(shape_fat + 3U * 2U, 2U);
	CHECK(!ufs::fat16_chain_shape_valid(shape_fat, sizeof(shape_fat), 2U, 2U, 7036U));
	put_le16_local(shape_fat + 2U * 2U, 7038U);
	put_le16_local(shape_fat + 3U * 2U, 0xfff8U);
	CHECK(!ufs::fat16_chain_shape_valid(shape_fat, sizeof(shape_fat), 2U, 2U, 7036U));
	put_le16_local(shape_fat + 2U * 2U, 0xfff7U);
	CHECK(!ufs::fat16_chain_shape_valid(shape_fat, sizeof(shape_fat), 2U, 1U, 7036U));

	uint8_t elf[52U + 2U * 32U] = {};
	elf[0] = 0x7fU; elf[1] = 'E'; elf[2] = 'L'; elf[3] = 'F';
	elf[4] = 1U; elf[5] = 1U; elf[6] = 1U;
	ufs::put_le32(elf + 28U, 52U);
	put_le16_local(elf + 40U, 52U);
	put_le16_local(elf + 42U, 32U);
	put_le16_local(elf + 44U, 2U);
	ufs::put_le32(elf + 52U + 32U + 0U, 1U);
	ufs::put_le32(elf + 52U + 32U + 4U, 23920640U);
	ufs::put_le32(elf + 52U + 32U + 16U, 1196U);
	ufs::put_le32(elf + 52U + 32U + 20U, 1196U);
	ufs::Elf32Layout layout = {};
	CHECK(ufs::elf32_parse_layout(elf, sizeof(elf), &layout));
	CHECK(layout.program_header_count == 2U);
	ufs::Elf32ProgramHeader ph = {};
	CHECK(ufs::elf32_program_header(elf, sizeof(elf), layout, 1U, &ph));
	CHECK(ph.type == 1U && ph.offset == 23920640U);
	CHECK(ph.filesz == 1196U && ph.memsz == 1196U);
	CHECK(!ufs::elf32_program_header(elf, sizeof(elf), layout, 2U, &ph));
	CHECK(!ufs::elf32_parse_layout(elf, 52U + 32U, &layout));
	elf[0] = 0U;
	CHECK(!ufs::elf32_parse_layout(elf, sizeof(elf), &layout));

	uint8_t verinfo_dir[ufs::kModemFatClusterBytes] = {};
	const char version_text[] =
	    "{\n"
	    "  \"Image_Build_IDs\": {\n"
	    "    \"modem\": \"MPSS.AT.2.0.c4.7-00070-8998_GEN_PACK-2.271073.1.277412.1\"\n"
	    "  },\n"
	    "  \"Metabuild_Info\": {\n"
	    "    \"Meta_Build_ID\": \"MSM8998.LA.1.1.c6-00017-STD.PROD-1.271073.1.277412.1\"\n"
	    "  },\n"
	    "  \"Version\": \"1.0\"\n"
	    "}\n";
	const uint32_t version_size = static_cast<uint32_t>(sizeof(version_text) - 1U);
	make_fat_entry(verinfo_dir, ufs::kModemVersionFileShortName, 0x20U, 6793U, version_size);
	CHECK(ufs::fat16_find_unique_short_entry(verinfo_dir, sizeof(verinfo_dir),
	    ufs::kModemVersionFileShortName, &found_entry));
	CHECK(found_entry.first_cluster == 6793U);
	CHECK(found_entry.size == version_size);

	uint8_t version_bytes[ufs::kModemFatClusterBytes] = {};
	std::memcpy(version_bytes, version_text, version_size);
	CHECK(ufs::modem_version_text_valid(version_bytes, version_size));
	version_bytes[version_size - 2U] = '9';
	CHECK(ufs::modem_version_text_valid(version_bytes, version_size));
	std::string altered_version(version_text, version_size);
	const std::string expected_modem =
	    "MPSS.AT.2.0.c4.7-00070-8998_GEN_PACK-2.271073.1.277412.1";
	const size_t modem_at = altered_version.find(expected_modem);
	CHECK(modem_at != std::string::npos);
	altered_version[modem_at + 4U] = 'X';
	CHECK(!ufs::modem_version_text_valid(
	    reinterpret_cast<const uint8_t *>(altered_version.data()), altered_version.size()));
	CHECK(!ufs::modem_version_text_valid(version_bytes, 32U));

	uint8_t duplicate_root[sizeof(root_dir)] = {};
	make_fat_entry(duplicate_root, ufs::kModemVerInfoShortName, 0x10U, 6792U, 0U);
	make_fat_entry(duplicate_root + 32U, ufs::kModemVerInfoShortName, 0x10U, 6792U, 0U);
	CHECK(!ufs::fat16_find_unique_short_entry(duplicate_root, sizeof(duplicate_root),
	    ufs::kModemVerInfoShortName, &found_entry));

	CHECK(write_file(out_dir + "/challenge.bin", challenge, sizeof(challenge)));
	CHECK(write_file(out_dir + "/response-stage-zero.bin", response_zero, sizeof(response_zero)));
	CHECK(write_file(out_dir + "/response-topology.bin", response_topology, sizeof(response_topology)));
	std::printf("PASS: challenge format, A2 modem GPT/FAT/version validation and SHNGROOT parsing\n");
	return 0;
}
