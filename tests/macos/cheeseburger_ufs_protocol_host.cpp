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

	CHECK(write_file(out_dir + "/challenge.bin", challenge, sizeof(challenge)));
	CHECK(write_file(out_dir + "/response-stage-zero.bin", response_zero, sizeof(response_zero)));
	CHECK(write_file(out_dir + "/response-topology.bin", response_topology, sizeof(response_topology)));
	std::printf("PASS: challenge format, nonce/target/bounds/checksum rejection, writer and topology-stage response\n");
	return 0;
}
