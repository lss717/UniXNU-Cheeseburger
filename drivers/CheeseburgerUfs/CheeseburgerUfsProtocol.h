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

} // namespace cheeseburger_ufs_protocol

#endif
