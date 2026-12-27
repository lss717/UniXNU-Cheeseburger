#ifndef CHEESEBURGER_UFS_PROTOCOL_H
#define CHEESEBURGER_UFS_PROTOCOL_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace cheeseburger_ufs_protocol {

constexpr size_t kRecordBytes = 4096;
constexpr size_t kChecksumOffset = 16;
constexpr size_t kChallengeUsedBytes = 192;
constexpr size_t kResponseUsedBytes = 256;

constexpr uint32_t kProtocolVersion = 1;
constexpr uint32_t kChallengeFlagArmed = 1U << 0;
constexpr uint32_t kResponseFlagWriterExecuted = 1U << 0;

constexpr uint64_t kTargetControllerBase = 0x1da4000ULL;
constexpr uint64_t kTargetControllerBytes = 0x2500ULL;
constexpr uint64_t kTargetPartitionFirstLba = 16863040ULL;
constexpr uint64_t kTargetPartitionLastLba = 29763578ULL;
constexpr uint64_t kTargetTailFirstLba = 29755387ULL;
constexpr uint32_t kTargetTailBlocks = 8192;
constexpr uint64_t kTargetMarkerLba = 29763578ULL;
constexpr uint32_t kTargetBlockBytes = 4096;
constexpr uint32_t kTargetLun = 0;
constexpr uint32_t kTopologyReturnStage = 0x4f504f54U; /* little-endian "TOPO" */

constexpr char kChallengeMagic[8] = {'C','B','C','H','A','L','0','1'};
constexpr char kResponseMagic[8] = {'C','B','R','E','S','P','0','1'};
constexpr char kTargetDevice[] = "cheeseburger";
constexpr char kTargetPartition[] = "userdata_ios";
constexpr char kXnuSource[] = "XNU";

constexpr size_t kMagicOffset = 0;
constexpr size_t kVersionOffset = 8;
constexpr size_t kRecordBytesOffset = 12;
constexpr size_t kFlagsOffset = 20;
constexpr size_t kSequenceOffset = 24;
constexpr size_t kAbsoluteLbaOffset = 32;
constexpr size_t kBlockBytesOffset = 40;
constexpr size_t kLunOffset = 44;
constexpr size_t kControllerBaseOffset = 48;
constexpr size_t kControllerBytesOffset = 56;
constexpr size_t kPartitionFirstOffset = 64;
constexpr size_t kPartitionLastOffset = 72;
constexpr size_t kTailFirstOffset = 80;
constexpr size_t kTailBlocksOffset = 88;
constexpr size_t kDeviceOffset = 96;
constexpr size_t kPartitionOffset = 128;
constexpr size_t kNonceOffset = 160;

constexpr size_t kChallengeChecksumOffset = 64;
constexpr size_t kWriterExecutedOffset = 68;
constexpr size_t kTopologyStageOffset = 72;
constexpr size_t kBuildIdOffset = 80;
constexpr size_t kBuildIdBytes = 64;
constexpr size_t kResponseNonceOffset = 144;
constexpr size_t kResponseDeviceOffset = 176;
constexpr size_t kResponsePartitionOffset = 208;
constexpr size_t kSourceOffset = 240;
constexpr size_t kSourceBytes = 16;

static_assert(kTargetMarkerLba == kTargetTailFirstLba + kTargetTailBlocks - 1,
    "marker must remain the final block of the reserved tail");
static_assert(kTargetMarkerLba == kTargetPartitionLastLba,
    "marker must remain the final block of userdata_ios");

static inline uint32_t get_le32(const uint8_t *bytes)
{
	return static_cast<uint32_t>(bytes[0]) |
	    (static_cast<uint32_t>(bytes[1]) << 8) |
	    (static_cast<uint32_t>(bytes[2]) << 16) |
	    (static_cast<uint32_t>(bytes[3]) << 24);
}

static inline uint64_t get_le64(const uint8_t *bytes)
{
	return static_cast<uint64_t>(get_le32(bytes)) |
	    (static_cast<uint64_t>(get_le32(bytes + 4)) << 32);
}

static inline void put_le32(uint8_t *bytes, uint32_t value)
{
	bytes[0] = static_cast<uint8_t>(value);
	bytes[1] = static_cast<uint8_t>(value >> 8);
	bytes[2] = static_cast<uint8_t>(value >> 16);
	bytes[3] = static_cast<uint8_t>(value >> 24);
}

static inline void put_le64(uint8_t *bytes, uint64_t value)
{
	put_le32(bytes, static_cast<uint32_t>(value));
	put_le32(bytes + 4, static_cast<uint32_t>(value >> 32));
}

static inline bool valid_nonce(const char *nonce)
{
	if (nonce == nullptr) {
		return false;
	}
	for (size_t i = 0; i < 32; ++i) {
		const char c = nonce[i];
		if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {
			return false;
		}
	}
	return nonce[32] == '\0';
}

static inline uint32_t checksum(const uint8_t *record, size_t bytes)
{
	uint32_t crc = 0xffffffffU;
	for (size_t i = 0; i < bytes; ++i) {
		const uint8_t value = (i >= kChecksumOffset && i < kChecksumOffset + 4) ? 0 : record[i];
		crc ^= value;
		for (unsigned bit = 0; bit < 8; ++bit) {
			crc = (crc >> 1) ^ (0xedb88320U & (0U - (crc & 1U)));
		}
	}
	return ~crc;
}

static inline void finalize(uint8_t *record)
{
	put_le32(record + kChecksumOffset, checksum(record, kRecordBytes));
}

static inline bool checksum_valid(const uint8_t *record)
{
	return get_le32(record + kChecksumOffset) == checksum(record, kRecordBytes);
}

static inline void write_string(uint8_t *record, size_t offset, size_t bytes, const char *text)
{
	memset(record + offset, 0, bytes);
	if (text == nullptr) {
		return;
	}
	size_t length = 0;
	while (length + 1 < bytes && text[length] != '\0') {
		record[offset + length] = static_cast<uint8_t>(text[length]);
		++length;
	}
}

static inline bool string_equals(const uint8_t *record, size_t offset, size_t bytes, const char *text)
{
	if (text == nullptr) {
		return false;
	}
	size_t length = 0;
	while (text[length] != '\0') {
		++length;
	}
	if (length >= bytes || memcmp(record + offset, text, length) != 0) {
		return false;
	}
	for (size_t i = length; i < bytes; ++i) {
		if (record[offset + i] != 0) {
			return false;
		}
	}
	return true;
}

static inline bool zero_tail(const uint8_t *record, size_t offset)
{
	for (size_t i = offset; i < kRecordBytes; ++i) {
		if (record[i] != 0) {
			return false;
		}
	}
	return true;
}

static inline bool challenge_valid(const uint8_t *record, const char *expected_nonce,
    uint64_t actual_controller_base, uint64_t actual_controller_bytes)
{
	if (record == nullptr || !valid_nonce(expected_nonce)) {
		return false;
	}
	if (memcmp(record, kChallengeMagic, sizeof(kChallengeMagic)) != 0 ||
	    get_le32(record + kVersionOffset) != kProtocolVersion ||
	    get_le32(record + kRecordBytesOffset) != kRecordBytes ||
	    get_le32(record + kFlagsOffset) != kChallengeFlagArmed ||
	    get_le64(record + kSequenceOffset) == 0 ||
	    get_le64(record + kAbsoluteLbaOffset) != kTargetMarkerLba ||
	    get_le32(record + kBlockBytesOffset) != kTargetBlockBytes ||
	    get_le32(record + kLunOffset) != kTargetLun ||
	    get_le64(record + kControllerBaseOffset) != kTargetControllerBase ||
	    get_le64(record + kControllerBytesOffset) != kTargetControllerBytes ||
	    get_le64(record + kPartitionFirstOffset) != kTargetPartitionFirstLba ||
	    get_le64(record + kPartitionLastOffset) != kTargetPartitionLastLba ||
	    get_le64(record + kTailFirstOffset) != kTargetTailFirstLba ||
	    get_le32(record + kTailBlocksOffset) != kTargetTailBlocks ||
	    !string_equals(record, kDeviceOffset, 32, kTargetDevice) ||
	    !string_equals(record, kPartitionOffset, 32, kTargetPartition)) {
		return false;
	}
	if (actual_controller_base != kTargetControllerBase ||
	    actual_controller_bytes != kTargetControllerBytes) {
		return false;
	}
	for (size_t i = 0; i < 32; ++i) {
		if (record[kNonceOffset + i] != static_cast<uint8_t>(expected_nonce[i])) {
			return false;
		}
	}
	return checksum_valid(record) && zero_tail(record, kChallengeUsedBytes);
}

static inline void build_challenge(uint8_t *record, uint64_t sequence, const char *nonce,
    uint64_t controller_base = kTargetControllerBase, uint64_t controller_bytes = kTargetControllerBytes)
{
	memset(record, 0, kRecordBytes);
	memcpy(record, kChallengeMagic, sizeof(kChallengeMagic));
	put_le32(record + kVersionOffset, kProtocolVersion);
	put_le32(record + kRecordBytesOffset, kRecordBytes);
	put_le32(record + kFlagsOffset, kChallengeFlagArmed);
	put_le64(record + kSequenceOffset, sequence);
	put_le64(record + kAbsoluteLbaOffset, kTargetMarkerLba);
	put_le32(record + kBlockBytesOffset, kTargetBlockBytes);
	put_le32(record + kLunOffset, kTargetLun);
	put_le64(record + kControllerBaseOffset, controller_base);
	put_le64(record + kControllerBytesOffset, controller_bytes);
	put_le64(record + kPartitionFirstOffset, kTargetPartitionFirstLba);
	put_le64(record + kPartitionLastOffset, kTargetPartitionLastLba);
	put_le64(record + kTailFirstOffset, kTargetTailFirstLba);
	put_le32(record + kTailBlocksOffset, kTargetTailBlocks);
	write_string(record, kDeviceOffset, 32, kTargetDevice);
	write_string(record, kPartitionOffset, 32, kTargetPartition);
	for (size_t i = 0; i < 32; ++i) {
		record[kNonceOffset + i] = static_cast<uint8_t>(nonce[i]);
	}
	finalize(record);
}

static inline bool build_response(uint8_t *record, const uint8_t *challenge,
    const char *build_id, uint32_t topology_stage)
{
	if (record == nullptr || challenge == nullptr || build_id == nullptr ||
	    build_id[0] == '\0' || strlen(build_id) >= kBuildIdBytes) {
		return false;
	}
	memset(record, 0, kRecordBytes);
	memcpy(record, kResponseMagic, sizeof(kResponseMagic));
	put_le32(record + kVersionOffset, kProtocolVersion);
	put_le32(record + kRecordBytesOffset, kRecordBytes);
	put_le32(record + kFlagsOffset, kResponseFlagWriterExecuted);
	put_le64(record + kSequenceOffset, get_le64(challenge + kSequenceOffset));
	put_le64(record + kAbsoluteLbaOffset, kTargetMarkerLba);
	put_le32(record + kBlockBytesOffset, kTargetBlockBytes);
	put_le32(record + kLunOffset, kTargetLun);
	put_le64(record + kControllerBaseOffset, kTargetControllerBase);
	put_le64(record + kControllerBytesOffset, kTargetControllerBytes);
	put_le32(record + kChallengeChecksumOffset, get_le32(challenge + kChecksumOffset));
	put_le32(record + kWriterExecutedOffset, 1);
	put_le32(record + kTopologyStageOffset, topology_stage);
	write_string(record, kBuildIdOffset, kBuildIdBytes, build_id);
	memcpy(record + kResponseNonceOffset, challenge + kNonceOffset, 32);
	write_string(record, kResponseDeviceOffset, 32, kTargetDevice);
	write_string(record, kResponsePartitionOffset, 32, kTargetPartition);
	write_string(record, kSourceOffset, kSourceBytes, kXnuSource);
	finalize(record);
	return true;
}

static inline bool response_valid(const uint8_t *record, const uint8_t *challenge,
    const char *expected_build_id, uint32_t expected_stage, bool require_stage)
{
	if (record == nullptr || challenge == nullptr || expected_build_id == nullptr ||
	    memcmp(record, kResponseMagic, sizeof(kResponseMagic)) != 0 ||
	    get_le32(record + kVersionOffset) != kProtocolVersion ||
	    get_le32(record + kRecordBytesOffset) != kRecordBytes ||
	    get_le32(record + kFlagsOffset) != kResponseFlagWriterExecuted ||
	    get_le64(record + kSequenceOffset) != get_le64(challenge + kSequenceOffset) ||
	    get_le64(record + kAbsoluteLbaOffset) != kTargetMarkerLba ||
	    get_le32(record + kBlockBytesOffset) != kTargetBlockBytes ||
	    get_le32(record + kLunOffset) != kTargetLun ||
	    get_le64(record + kControllerBaseOffset) != kTargetControllerBase ||
	    get_le64(record + kControllerBytesOffset) != kTargetControllerBytes ||
	    get_le32(record + kChallengeChecksumOffset) != get_le32(challenge + kChecksumOffset) ||
	    get_le32(record + kWriterExecutedOffset) != 1 ||
	    get_le32(record + kTopologyStageOffset) != expected_stage ||
	    !string_equals(record, kBuildIdOffset, kBuildIdBytes, expected_build_id) ||
	    memcmp(record + kResponseNonceOffset, challenge + kNonceOffset, 32) != 0 ||
	    !string_equals(record, kResponseDeviceOffset, 32, kTargetDevice) ||
	    !string_equals(record, kResponsePartitionOffset, 32, kTargetPartition) ||
	    !string_equals(record, kSourceOffset, kSourceBytes, kXnuSource)) {
		return false;
	}
	if (require_stage && expected_stage != kTopologyReturnStage) {
		return false;
	}
	return checksum_valid(record) && zero_tail(record, kResponseUsedBytes);
}

// SHNGROOT is the UniXNU userdata manifest.  Each flag-1, 512-byte-block
// entry is a whole disk image (the OS image has its own GPT; SystemOS is a
// whole-disk APFS container), so it must be published as its own
// IOBlockStorageDevice rather than as a partition of the phone GPT.
constexpr size_t kShngrootManifestBytes = 4096;
constexpr size_t kShngrootDigestOffset = 4064;
constexpr size_t kShngrootHeaderBytes = 24;
constexpr size_t kShngrootEntryBytes = 128;
constexpr uint32_t kShngrootWindowBlockBytes = 512;
constexpr uint32_t kShngrootWindowFlagReadOnly = 1;
constexpr unsigned kMaxShngrootWindows = 4;

struct ShngrootWindow {
	char name[32];
	uint64_t offset;
	uint64_t bytes;
	uint32_t block_bytes;
	uint32_t flags;
};

struct ShngrootManifest {
	uint32_t version;
	uint32_t count;
	uint64_t image_bytes;
	uint32_t window_count;
	ShngrootWindow windows[kMaxShngrootWindows];
};

static inline bool shngroot_name_valid(const uint8_t *entry)
{
	size_t length = 0;
	while (length + 1 < 32 && entry[length] >= 0x20 && entry[length] <= 0x7e) {
		++length;
	}
	if (length == 0 || entry[length] != 0) {
		return false;
	}
	for (size_t i = length + 1; i < 32; ++i) {
		if (entry[i] != 0) {
			return false;
		}
	}
	return true;
}

static inline bool parse_shngroot_manifest(const uint8_t *manifest,
    uint64_t userdata_bytes, ShngrootManifest *out)
{
	if (manifest == nullptr || out == nullptr ||
	    memcmp(manifest, "SHNGROOT", 8) != 0) {
		return false;
	}
	const uint32_t version = get_le32(manifest + 8);
	const uint32_t count = get_le32(manifest + 12);
	if ((version != 1 && version != 2) ||
	    (version == 1 && (count == 0 || count > 4)) ||
	    (version == 2 && (count == 0 || count > 8))) {
		return false;
	}
	const uint64_t image_bytes = get_le64(manifest + 16);
	if (image_bytes == 0 || image_bytes > userdata_bytes) {
		return false;
	}
	memset(out, 0, sizeof(*out));
	out->version = version;
	out->count = count;
	out->image_bytes = image_bytes;

	for (uint32_t i = 0; i < count; ++i) {
		const uint8_t *entry = manifest + kShngrootHeaderBytes +
		    static_cast<size_t>(i) * kShngrootEntryBytes;
		const uint64_t offset = get_le64(entry + 32);
		const uint64_t bytes = get_le64(entry + 40);
		const uint32_t block_bytes = get_le32(entry + 48);
		const uint32_t flags = get_le32(entry + 52);
		if (block_bytes != kShngrootWindowBlockBytes ||
		    flags != kShngrootWindowFlagReadOnly) {
			continue;
		}
		if (!shngroot_name_valid(entry) || bytes == 0 ||
		    (offset & (kShngrootWindowBlockBytes - 1)) != 0 ||
		    (bytes & (kShngrootWindowBlockBytes - 1)) != 0 ||
		    offset < kShngrootManifestBytes || offset >= image_bytes ||
		    bytes > image_bytes - offset ||
		    out->window_count >= kMaxShngrootWindows) {
			return false;
		}
		ShngrootWindow &window = out->windows[out->window_count++];
		memcpy(window.name, entry, sizeof(window.name));
		window.offset = offset;
		window.bytes = bytes;
		window.block_bytes = block_bytes;
		window.flags = flags;
	}
	return out->window_count != 0;
}

// Scheme A2: fixed read-only modem geometry established by A0/A1.
// These values bind the driver to the verified LUN 4 partition; they are not
// inferred from a runtime device name and do not expose a generic LUN reader.
constexpr uint32_t kModemLun = 4;
constexpr uint64_t kModemDiskBlocks = 1048576ULL;
constexpr uint64_t kModemPartitionFirstLba = 1802ULL;
constexpr uint64_t kModemPartitionLastLba = 29961ULL;
constexpr uint64_t kModemPartitionBlocks = 28160ULL;
constexpr uint64_t kModemPartitionBytes = 115343360ULL;
constexpr uint32_t kModemGptEntryIndex = 10U;
constexpr uint32_t kModemGptEntryCount = 64U;
constexpr uint32_t kModemGptEntrySize = 128U;
constexpr size_t kGptHeaderMinimumBytes = 92;
constexpr size_t kGptHeaderCrcOffset = 16;
constexpr size_t kGptDiskGuidOffset = 56;
constexpr size_t kGptEntryTypeGuidOffset = 0;
constexpr size_t kGptEntryUniqueGuidOffset = 16;
constexpr size_t kGptEntryFirstLbaOffset = 32;
constexpr size_t kGptEntryLastLbaOffset = 40;
constexpr size_t kGptEntryNameOffset = 56;
constexpr size_t kGptEntryNameBytes = 72;
constexpr unsigned kMaxGptEntryBlocks = 32;

static_assert(kModemPartitionLastLba - kModemPartitionFirstLba + 1ULL ==
    kModemPartitionBlocks, "modem GPT range must match verified A0 geometry");
static_assert(kModemPartitionBlocks * kTargetBlockBytes == kModemPartitionBytes,
    "modem byte size must match verified A0 geometry");

constexpr uint16_t kModemFatSectorBytes = 4096U;
constexpr uint8_t kModemFatSectorsPerCluster = 4U;
constexpr uint16_t kModemFatReservedSectors = 1U;
constexpr uint8_t kModemFatCount = 2U;
constexpr uint16_t kModemFatRootEntries = 512U;
constexpr uint16_t kModemFatSizeSectors = 4U;
constexpr uint32_t kModemFatTotalSectors = 28160U;
constexpr uint32_t kModemFatRootDirSectors =
    (kModemFatRootEntries * 32U + kModemFatSectorBytes - 1U) / kModemFatSectorBytes;
constexpr uint32_t kModemFatFirstDataSector =
    kModemFatReservedSectors + kModemFatCount * kModemFatSizeSectors + kModemFatRootDirSectors;
constexpr uint32_t kModemFatClusterBytes = kModemFatSectorBytes * kModemFatSectorsPerCluster;
constexpr char kModemVerInfoShortName[] = "VERINFO    ";
constexpr char kModemVersionFileShortName[] = "VER_INFOTXT";
constexpr char kModemImageDirectoryShortName[] = "IMAGE      ";
constexpr char kModemExpectedBuildId[] =
    "MPSS.AT.2.0.c4.7-00070-8998_GEN_PACK-2.271073.1.277412.1";
constexpr char kModemExpectedMetaBuildId[] =
    "MSM8998.LA.1.1.c6-00017-STD.PROD-1.271073.1.277412.1";

static_assert(kModemFatRootDirSectors == 4U, "modem FAT root directory geometry changed");
static_assert(kModemFatFirstDataSector == 13U, "modem FAT data sector geometry changed");

struct GptHeader {
    uint32_t revision;
    uint32_t header_bytes;
    uint32_t header_crc;
    uint64_t my_lba;
    uint64_t alternate_lba;
    uint64_t first_usable_lba;
    uint64_t last_usable_lba;
    uint64_t entries_lba;
    uint32_t entry_count;
    uint32_t entry_size;
    uint32_t entries_crc;
    uint8_t disk_guid[16];
};

struct GptModemEntry {
    uint32_t index;
    uint64_t first_lba;
    uint64_t last_lba;
};

struct Fat16Geometry {
    uint32_t bytes_per_sector;
    uint32_t sectors_per_cluster;
    uint32_t reserved_sectors;
    uint32_t fat_count;
    uint32_t root_entries;
    uint32_t fat_size_sectors;
    uint32_t total_sectors;
    uint32_t root_dir_sectors;
    uint32_t root_dir_start_sector;
    uint32_t first_data_sector;
    uint32_t cluster_bytes;
    uint32_t data_clusters;
};

struct Fat16Entry {
    uint8_t attributes;
    uint32_t first_cluster;
    uint32_t size;
};

static inline uint16_t get_le16(const uint8_t *bytes)
{
    return static_cast<uint16_t>(static_cast<uint16_t>(bytes[0]) |
        (static_cast<uint16_t>(bytes[1]) << 8));
}

static inline uint32_t crc32_bytes(const uint8_t *bytes, size_t length)
{
    uint32_t crc = 0xffffffffU;
    for (size_t i = 0; i < length; ++i) {
        crc ^= bytes[i];
        for (unsigned bit = 0; bit < 8; ++bit) {
            crc = (crc >> 1) ^ (0xedb88320U & (0U - (crc & 1U)));
        }
    }
    return ~crc;
}

static inline bool all_zero(const uint8_t *bytes, size_t length)
{
    for (size_t i = 0; i < length; ++i) {
        if (bytes[i] != 0) {
            return false;
        }
    }
    return true;
}

static inline bool gpt_parse_header(const uint8_t *block, size_t block_bytes,
    GptHeader *out)
{
    if (block == nullptr || out == nullptr || block_bytes < kGptHeaderMinimumBytes ||
        memcmp(block, "EFI PART", 8) != 0) {
        return false;
    }
    const uint32_t revision = get_le32(block + 8);
    const uint32_t header_bytes = get_le32(block + 12);
    const uint32_t stored_crc = get_le32(block + kGptHeaderCrcOffset);
    const uint32_t reserved = get_le32(block + 20);
    const uint64_t my_lba = get_le64(block + 24);
    const uint64_t alternate_lba = get_le64(block + 32);
    const uint64_t first_usable = get_le64(block + 40);
    const uint64_t last_usable = get_le64(block + 48);
    const uint64_t entries_lba = get_le64(block + 72);
    const uint32_t entry_count = get_le32(block + 80);
    const uint32_t entry_size = get_le32(block + 84);
    const uint32_t entries_crc = get_le32(block + 88);

    if (revision != 0x00010000U || reserved != 0U ||
        header_bytes < kGptHeaderMinimumBytes || header_bytes > block_bytes ||
        my_lba < 1ULL || alternate_lba < 1ULL || my_lba == alternate_lba ||
        first_usable < 2ULL || first_usable > last_usable ||
        last_usable >= (my_lba > alternate_lba ? my_lba : alternate_lba) ||
        entry_count == 0U || entry_count > 4096U ||
        entry_size < 128U || (entry_size & 7U) != 0U || entry_size > 512U) {
        return false;
    }

    uint32_t crc = 0xffffffffU;
    for (uint32_t i = 0; i < header_bytes; ++i) {
        const uint8_t value =
            (i >= kGptHeaderCrcOffset && i < kGptHeaderCrcOffset + 4U) ? 0U : block[i];
        crc ^= value;
        for (unsigned bit = 0; bit < 8; ++bit) {
            crc = (crc >> 1) ^ (0xedb88320U & (0U - (crc & 1U)));
        }
    }
    if (~crc != stored_crc) {
        return false;
    }

    out->revision = revision;
    out->header_bytes = header_bytes;
    out->header_crc = stored_crc;
    out->my_lba = my_lba;
    out->alternate_lba = alternate_lba;
    out->first_usable_lba = first_usable;
    out->last_usable_lba = last_usable;
    out->entries_lba = entries_lba;
    out->entry_count = entry_count;
    out->entry_size = entry_size;
    out->entries_crc = entries_crc;
    memcpy(out->disk_guid, block + kGptDiskGuidOffset, sizeof(out->disk_guid));
    return true;
}

static inline uint32_t gpt_entry_blocks(const GptHeader &header, uint32_t block_bytes)
{
    if (block_bytes == 0U || header.entry_count == 0U || header.entry_count > 4096U ||
        header.entry_size < 128U || header.entry_size > 512U ||
        header.entry_count > 0xffffffffU / header.entry_size) {
        return 0U;
    }
    const uint64_t bytes = static_cast<uint64_t>(header.entry_count) * header.entry_size;
    const uint64_t blocks = (bytes + block_bytes - 1ULL) / block_bytes;
    return blocks == 0ULL || blocks > kMaxGptEntryBlocks ? 0U : static_cast<uint32_t>(blocks);
}

static inline bool gpt_headers_form_verified_pair(const GptHeader &primary,
    const GptHeader &backup, uint64_t disk_blocks, uint32_t block_bytes)
{
    if (disk_blocks < 3ULL || primary.my_lba != 1ULL ||
        primary.alternate_lba != disk_blocks - 1ULL ||
        backup.my_lba != disk_blocks - 1ULL || backup.alternate_lba != 1ULL ||
        primary.entry_count != kModemGptEntryCount ||
        backup.entry_count != kModemGptEntryCount ||
        primary.entry_size != kModemGptEntrySize ||
        backup.entry_size != kModemGptEntrySize ||
        primary.entries_crc != backup.entries_crc ||
        primary.first_usable_lba != backup.first_usable_lba ||
        primary.last_usable_lba != backup.last_usable_lba ||
        memcmp(primary.disk_guid, backup.disk_guid, sizeof(primary.disk_guid)) != 0 ||
        all_zero(primary.disk_guid, sizeof(primary.disk_guid))) {
        return false;
    }
    const uint32_t primary_blocks = gpt_entry_blocks(primary, block_bytes);
    const uint32_t backup_blocks = gpt_entry_blocks(backup, block_bytes);
    if (primary_blocks == 0U || primary_blocks != backup_blocks ||
        primary.entries_lba < 2ULL ||
        primary.entries_lba > primary.first_usable_lba ||
        static_cast<uint64_t>(primary_blocks) >
            primary.first_usable_lba - primary.entries_lba ||
        backup.entries_lba <= primary.last_usable_lba ||
        backup.entries_lba >= backup.my_lba ||
        static_cast<uint64_t>(backup_blocks) > backup.my_lba - backup.entries_lba) {
        return false;
    }
    return true;
}

static inline bool gpt_utf16_names_equal(const uint8_t *left, const uint8_t *right)
{
    for (size_t i = 0; i < kGptEntryNameBytes; i += 2) {
        uint16_t a = get_le16(left + i);
        uint16_t b = get_le16(right + i);
        if (a >= 'A' && a <= 'Z') a = static_cast<uint16_t>(a + ('a' - 'A'));
        if (b >= 'A' && b <= 'Z') b = static_cast<uint16_t>(b + ('a' - 'A'));
        if (a != b) {
            return false;
        }
        if (a == 0U) {
            return true;
        }
    }
    return true;
}

static inline bool gpt_utf16_name_ascii_equals(const uint8_t *name, const char *text)
{
    if (name == nullptr || text == nullptr) {
        return false;
    }
    size_t offset = 0;
    for (; text[offset] != '\0'; ++offset) {
        if ((offset + 1U) * 2U > kGptEntryNameBytes ||
            get_le16(name + offset * 2U) != static_cast<uint8_t>(text[offset])) {
            return false;
        }
    }
    for (size_t i = offset; i < kGptEntryNameBytes / 2U; ++i) {
        if (get_le16(name + i * 2U) != 0U) {
            return false;
        }
    }
    return offset != 0;
}

static inline bool gpt_entries_verify_and_find_modem(const uint8_t *entries,
    size_t entry_bytes, const GptHeader &header, GptModemEntry *out)
{
    if (entries == nullptr || out == nullptr || entry_bytes == 0U ||
        header.entry_count != kModemGptEntryCount ||
        header.entry_size != kModemGptEntrySize ||
        entry_bytes != static_cast<size_t>(header.entry_count) * header.entry_size ||
        crc32_bytes(entries, entry_bytes) != header.entries_crc) {
        return false;
    }

    bool found_modem = false;
    GptModemEntry modem = {};
    for (uint32_t index = 0; index < header.entry_count; ++index) {
        const uint8_t *entry = entries + static_cast<size_t>(index) * header.entry_size;
        if (all_zero(entry + kGptEntryTypeGuidOffset, 16U)) {
            continue;
        }
        const uint8_t *unique = entry + kGptEntryUniqueGuidOffset;
        const uint8_t *name = entry + kGptEntryNameOffset;
        const uint64_t first_lba = get_le64(entry + kGptEntryFirstLbaOffset);
        const uint64_t last_lba = get_le64(entry + kGptEntryLastLbaOffset);
        if (all_zero(unique, 16U) || get_le16(name) == 0U ||
            first_lba > last_lba ||
            first_lba < header.first_usable_lba || last_lba > header.last_usable_lba) {
            return false;
        }
        for (uint32_t prior_index = 0; prior_index < index; ++prior_index) {
            const uint8_t *prior =
                entries + static_cast<size_t>(prior_index) * header.entry_size;
            if (all_zero(prior + kGptEntryTypeGuidOffset, 16U)) {
                continue;
            }
            if (memcmp(unique, prior + kGptEntryUniqueGuidOffset, 16U) == 0 ||
                gpt_utf16_names_equal(name, prior + kGptEntryNameOffset)) {
                return false;
            }
            const uint64_t prior_first = get_le64(prior + kGptEntryFirstLbaOffset);
            const uint64_t prior_last = get_le64(prior + kGptEntryLastLbaOffset);
            if (!(last_lba < prior_first || first_lba > prior_last)) {
                return false;
            }
        }
        if (gpt_utf16_name_ascii_equals(name, "modem")) {
            if (found_modem) {
                return false;
            }
            found_modem = true;
            modem.index = index + 1U;
            modem.first_lba = first_lba;
            modem.last_lba = last_lba;
        }
    }
    if (!found_modem || modem.index != kModemGptEntryIndex ||
        modem.first_lba != kModemPartitionFirstLba ||
        modem.last_lba != kModemPartitionLastLba) {
        return false;
    }
    *out = modem;
    return true;
}

static inline bool fat16_parse_modem_bpb(const uint8_t *boot, size_t boot_bytes,
    uint64_t partition_blocks, Fat16Geometry *out)
{
    if (boot == nullptr || out == nullptr || boot_bytes < 512U ||
        boot[510] != 0x55U || boot[511] != 0xaaU) {
        return false;
    }
    const uint32_t bytes_per_sector = get_le16(boot + 11);
    const uint32_t sectors_per_cluster = boot[13];
    const uint32_t reserved_sectors = get_le16(boot + 14);
    const uint32_t fat_count = boot[16];
    const uint32_t root_entries = get_le16(boot + 17);
    const uint32_t total16 = get_le16(boot + 19);
    const uint32_t media = boot[21];
    const uint32_t fat_size_sectors = get_le16(boot + 22);
    const uint32_t hidden_sectors = get_le32(boot + 28);
    const uint32_t total32 = get_le32(boot + 32);

    if (total16 != 0U || total32 == 0U || hidden_sectors != 0U ||
        bytes_per_sector != kModemFatSectorBytes ||
        sectors_per_cluster != kModemFatSectorsPerCluster ||
        reserved_sectors != kModemFatReservedSectors ||
        fat_count != kModemFatCount || root_entries != kModemFatRootEntries ||
        media != 0xf8U || fat_size_sectors != kModemFatSizeSectors ||
        total32 != kModemFatTotalSectors) {
        return false;
    }
    const uint64_t volume_bytes = static_cast<uint64_t>(total32) * bytes_per_sector;
    if (partition_blocks > UINT64_MAX / kTargetBlockBytes ||
        volume_bytes != partition_blocks * kTargetBlockBytes) {
        return false;
    }
    const uint32_t root_dir_sectors =
        (root_entries * 32U + bytes_per_sector - 1U) / bytes_per_sector;
    const uint32_t root_dir_start_sector = reserved_sectors + fat_count * fat_size_sectors;
    const uint32_t first_data_sector = root_dir_start_sector + root_dir_sectors;
    if (root_dir_sectors != kModemFatRootDirSectors ||
        first_data_sector != kModemFatFirstDataSector ||
        total32 <= first_data_sector) {
        return false;
    }
    const uint32_t data_clusters = (total32 - first_data_sector) / sectors_per_cluster;
    const uint32_t fat_entry_capacity =
        (fat_size_sectors * bytes_per_sector) / 2U;
    if (data_clusters < 4085U || data_clusters >= 65525U ||
        fat_entry_capacity < data_clusters + 2U) {
        return false;
    }

    out->bytes_per_sector = bytes_per_sector;
    out->sectors_per_cluster = sectors_per_cluster;
    out->reserved_sectors = reserved_sectors;
    out->fat_count = fat_count;
    out->root_entries = root_entries;
    out->fat_size_sectors = fat_size_sectors;
    out->total_sectors = total32;
    out->root_dir_sectors = root_dir_sectors;
    out->root_dir_start_sector = root_dir_start_sector;
    out->first_data_sector = first_data_sector;
    out->cluster_bytes = bytes_per_sector * sectors_per_cluster;
    out->data_clusters = data_clusters;
    return true;
}

static inline bool fat16_cluster_lba(const Fat16Geometry &geometry,
    uint64_t partition_first_lba, uint32_t cluster, uint64_t *lba)
{
    if (lba == nullptr || cluster < 2U ||
        cluster >= geometry.data_clusters + 2U ||
        geometry.sectors_per_cluster == 0U) {
        return false;
    }
    const uint64_t sector = static_cast<uint64_t>(geometry.first_data_sector) +
        static_cast<uint64_t>(cluster - 2U) * geometry.sectors_per_cluster;
    if (sector > UINT64_MAX - partition_first_lba) {
        return false;
    }
    *lba = partition_first_lba + sector;
    return true;
}

static inline bool fat16_cluster_count_for_size(uint32_t size, uint32_t cluster_bytes,
    uint32_t *count)
{
    if (size == 0U || cluster_bytes == 0U || count == nullptr) {
        return false;
    }
    const uint64_t clusters = (static_cast<uint64_t>(size) + cluster_bytes - 1U) /
        cluster_bytes;
    if (clusters == 0ULL || clusters > UINT32_MAX) {
        return false;
    }
    *count = static_cast<uint32_t>(clusters);
    return true;
}

static inline bool fat16_table_next_cluster(const uint8_t *table, size_t table_bytes,
    uint32_t cluster, uint32_t *next, bool *eoc)
{
    if (table == nullptr || next == nullptr || eoc == nullptr || cluster < 2U ||
        table_bytes < 4U || (table_bytes / 2U) <= cluster) {
        return false;
    }
    const uint16_t value = get_le16(table + static_cast<size_t>(cluster) * 2U);
    if (value >= 0xfff8U) {
        *next = 0U;
        *eoc = true;
        return true;
    }
    if (value == 0U || value == 0xfff7U || (value >= 0xfff0U && value < 0xfff8U)) {
        return false;
    }
    *next = value;
    *eoc = false;
    return true;
}

static inline bool fat16_chain_shape_valid(const uint8_t *table, size_t table_bytes,
    uint32_t first_cluster, uint32_t cluster_count, uint32_t data_clusters)
{
    if (table == nullptr || cluster_count == 0U || first_cluster < 2U ||
        data_clusters >= UINT32_MAX - 1U || first_cluster >= data_clusters + 2U) {
        return false;
    }
    uint32_t cluster = first_cluster;
    for (uint32_t index = 0U; index < cluster_count; ++index) {
        if (cluster < 2U || cluster >= data_clusters + 2U) {
            return false;
        }
        uint32_t next = 0U;
        bool eoc = false;
        if (!fat16_table_next_cluster(table, table_bytes, cluster, &next, &eoc)) {
            return false;
        }
        if (index + 1U < cluster_count) {
            if (eoc) {
                return false;
            }
            cluster = next;
        } else if (!eoc) {
            return false;
        }
    }
    return true;
}

static inline bool fat16_find_unique_short_entry(const uint8_t *directory,
    size_t directory_bytes, const char *short_name, Fat16Entry *out)
{
    if (directory == nullptr || out == nullptr || short_name == nullptr ||
        strlen(short_name) != 11U || directory_bytes < 32U ||
        (directory_bytes % 32U) != 0U) {
        return false;
    }
    bool found = false;
    Fat16Entry result = {};
    for (size_t offset = 0; offset + 32U <= directory_bytes; offset += 32U) {
        const uint8_t *entry = directory + offset;
        if (entry[0] == 0x00U) {
            break;
        }
        if (entry[0] == 0xe5U) {
            continue;
        }
        const uint8_t attributes = entry[11];
        if ((attributes & 0x0fU) == 0x0fU || (attributes & 0x08U) != 0U) {
            continue;
        }
        if (memcmp(entry, short_name, 11U) != 0) {
            continue;
        }
        if (found || get_le16(entry + 20) != 0U) {
            return false;
        }
        found = true;
        result.attributes = attributes;
        result.first_cluster = get_le16(entry + 26);
        result.size = get_le32(entry + 28);
    }
    if (!found) {
        return false;
    }
    *out = result;
    return true;
}

struct Fat16DirectoryMatch {
    uint32_t count;
    bool high_cluster_nonzero;
    Fat16Entry first;
};

static inline bool fat16_scan_short_name(const uint8_t *directory,
    size_t directory_bytes, const char *short_name, Fat16DirectoryMatch *out)
{
    if (directory == nullptr || out == nullptr || short_name == nullptr ||
        strlen(short_name) != 11U || (directory_bytes % 32U) != 0U) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    for (size_t offset = 0; offset + 32U <= directory_bytes; offset += 32U) {
        const uint8_t *entry = directory + offset;
        if (entry[0] == 0x00U) {
            break;
        }
        if (entry[0] == 0xe5U) {
            continue;
        }
        const uint8_t attributes = entry[11];
        if ((attributes & 0x0fU) == 0x0fU || (attributes & 0x08U) != 0U ||
            memcmp(entry, short_name, 11U) != 0) {
            continue;
        }
        if (out->count == 0U) {
            out->first.attributes = attributes;
            out->first.first_cluster = get_le16(entry + 26);
            out->first.size = get_le32(entry + 28);
        }
        if (get_le16(entry + 20) != 0U) {
            out->high_cluster_nonzero = true;
        }
        if (out->count != UINT32_MAX) {
            ++out->count;
        }
    }
    return true;
}

struct Elf32Layout {
    uint32_t program_header_offset;
    uint32_t program_header_entry_size;
    uint32_t program_header_count;
};

struct Elf32ProgramHeader {
    uint32_t type;
    uint32_t offset;
    uint32_t vaddr;
    uint32_t paddr;
    uint32_t filesz;
    uint32_t memsz;
    uint32_t flags;
    uint32_t align;
};

static inline bool elf32_parse_layout(const uint8_t *data, size_t bytes,
    Elf32Layout *out)
{
    if (data == nullptr || out == nullptr || bytes < 52U ||
        data[0] != 0x7fU || data[1] != 'E' || data[2] != 'L' || data[3] != 'F' ||
        data[4] != 1U || data[5] != 1U || data[6] != 1U) {
        return false;
    }
    const uint32_t phoff = get_le32(data + 28);
    const uint32_t ehsize = get_le16(data + 40);
    const uint32_t phentsize = get_le16(data + 42);
    const uint32_t phnum = get_le16(data + 44);
    if (ehsize != 52U || phentsize != 32U || phnum == 0U || phnum > 64U ||
        phoff < 52U || static_cast<uint64_t>(phoff) +
            static_cast<uint64_t>(phnum) * phentsize > bytes) {
        return false;
    }
    out->program_header_offset = phoff;
    out->program_header_entry_size = phentsize;
    out->program_header_count = phnum;
    return true;
}

static inline bool elf32_program_header(const uint8_t *data, size_t bytes,
    const Elf32Layout &layout, uint32_t index, Elf32ProgramHeader *out)
{
    if (data == nullptr || out == nullptr || index >= layout.program_header_count ||
        layout.program_header_entry_size != 32U) {
        return false;
    }
    const uint64_t offset = static_cast<uint64_t>(layout.program_header_offset) +
        static_cast<uint64_t>(index) * 32ULL;
    if (offset > bytes || bytes - static_cast<size_t>(offset) < 32U) {
        return false;
    }
    const uint8_t *entry = data + static_cast<size_t>(offset);
    out->type = get_le32(entry + 0);
    out->offset = get_le32(entry + 4);
    out->vaddr = get_le32(entry + 8);
    out->paddr = get_le32(entry + 12);
    out->filesz = get_le32(entry + 16);
    out->memsz = get_le32(entry + 20);
    out->flags = get_le32(entry + 24);
    out->align = get_le32(entry + 28);
    return true;
}

static inline uint32_t fat16_target_metadata_failure_mask(
    const Fat16Entry &entry, uint32_t expected_size, uint32_t data_clusters)
{
    uint32_t mask = 0U;
    if ((entry.attributes & 0x18U) != 0U) {
        mask |= 1U;
    }
    if (entry.size != expected_size) {
        mask |= 2U;
    }
    if (entry.first_cluster < 2U || data_clusters >= UINT32_MAX - 1U ||
        entry.first_cluster >= data_clusters + 2U) {
        mask |= 4U;
    }
    return mask;
}

static inline bool text_contains_json_string(const uint8_t *text, size_t text_bytes,
    const char *key, const char *value)
{
    if (text == nullptr || key == nullptr || value == nullptr) {
        return false;
    }
    const size_t key_length = strlen(key);
    const size_t value_length = strlen(value);
    if (key_length == 0U || value_length == 0U || text_bytes < key_length + 4U) {
        return false;
    }
    for (size_t at = 0; at + 1U + key_length + 1U <= text_bytes; ++at) {
        if (text[at] != '"' ||
            memcmp(text + at + 1U, key, key_length) != 0 ||
            text[at + 1U + key_length] != '"') {
            continue;
        }
        size_t cursor = at + key_length + 2U;
        while (cursor < text_bytes &&
            (text[cursor] == ' ' || text[cursor] == '\t' ||
             text[cursor] == '\r' || text[cursor] == '\n')) {
            ++cursor;
        }
        if (cursor >= text_bytes || text[cursor] != ':') {
            continue;
        }
        ++cursor;
        while (cursor < text_bytes &&
            (text[cursor] == ' ' || text[cursor] == '\t' ||
             text[cursor] == '\r' || text[cursor] == '\n')) {
            ++cursor;
        }
        if (cursor + value_length + 2U > text_bytes ||
            text[cursor] != '"' ||
            memcmp(text + cursor + 1U, value, value_length) != 0 ||
            text[cursor + 1U + value_length] != '"') {
            return false;
        }
        return true;
    }
    return false;
}

static inline bool modem_version_text_valid(const uint8_t *text, size_t text_bytes)
{
    if (text == nullptr || text_bytes < 64U || text_bytes > 16384U) {
        return false;
    }
    for (size_t i = 0; i < text_bytes; ++i) {
        if (text[i] == 0U) {
            return false;
        }
    }
    return text_contains_json_string(text, text_bytes, "modem", kModemExpectedBuildId) &&
        text_contains_json_string(text, text_bytes, "Meta_Build_ID",
                                  kModemExpectedMetaBuildId);
}

} // namespace cheeseburger_ufs_protocol

#endif
