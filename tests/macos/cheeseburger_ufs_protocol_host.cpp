#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include "CheeseburgerUfsProtocol.h"

namespace ufs = cheeseburger_ufs_protocol;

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

	CHECK(write_file(out_dir + "/challenge.bin", challenge, sizeof(challenge)));
	CHECK(write_file(out_dir + "/response-stage-zero.bin", response_zero, sizeof(response_zero)));
	CHECK(write_file(out_dir + "/response-topology.bin", response_topology, sizeof(response_topology)));
	std::printf("PASS: challenge format, nonce/target/bounds/checksum rejection, writer and topology-stage response\n");
	return 0;
}
