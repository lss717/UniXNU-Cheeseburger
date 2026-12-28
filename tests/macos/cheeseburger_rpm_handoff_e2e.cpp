// SPDX-License-Identifier: BSD-2-Clause-Patent
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

#include "CheeseburgerGpuA2B26Core.h"

extern "C" int a2b29_parse_adt(const uint8_t *, size_t, uint64_t *);
extern "C" int a2b29_write_if_gate(uint8_t *, size_t, const char *, uint64_t *);

using namespace cheeseburger_gpu_a2b26;

static bool read_file(const char *path, std::vector<uint8_t> &out)
{
    std::ifstream file(path, std::ios::binary);
    if (!file) return false;
    out.assign(std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>());
    return true;
}

static bool write_file(const char *path, const std::vector<uint8_t> &data)
{
    std::ofstream file(path, std::ios::binary);
    if (!file) return false;
    file.write(reinterpret_cast<const char *>(data.data()),
               static_cast<std::streamsize>(data.size()));
    return static_cast<bool>(file);
}

static void print_record(const Observation &obs, ParseResult result, const HandoffAssessment &a)
{
    std::printf(
        "\"xnu_result\":\"%s\",\"status\":%u,\"target_base\":%llu,"
        "\"target_size\":%llu,\"match_count\":%u,\"overflow\":%u,"
        "\"rpm_region_observed\":%s,\"exact_descriptor_observed\":%s,"
        "\"predecessor_handoff_proven\":%s,\"firmware_global_exclusion_proven\":%s,"
        "\"blockers\":%u",
        parseResultName(result),
        static_cast<unsigned>(obs.status),
        static_cast<unsigned long long>(obs.target_base),
        static_cast<unsigned long long>(obs.target_size),
        obs.match_count, obs.overflow,
        a.rpm_region_observed ? "true" : "false",
        a.exact_descriptor_observed ? "true" : "false",
        a.predecessor_handoff_proven ? "true" : "false",
        a.firmware_global_exclusion_proven ? "true" : "false",
        a.blockers);
}

int main(int argc, char **argv)
{
    if (argc == 3 && std::strcmp(argv[1], "--parse-record") == 0) {
        std::vector<uint8_t> blob;
        if (!read_file(argv[2], blob)) return 2;
        if (blob.size() > kObservationSize) blob.resize(kObservationSize);
        Observation obs{};
        const ParseResult result = parseObservation(
            blob.empty() ? nullptr : blob.data(),
            static_cast<uint32_t>(blob.size()), obs);
        HandoffInputs in{};
        in.same_boot = true;
        in.parse_result = result;
        in.observation = &obs;
        in.firmware_client_state = FirmwareClientState::Unknown;
        const HandoffAssessment a = assessHandoff(in);
        std::printf("{");
        print_record(obs, result, a);
        std::printf("}\n");
        return 0;
    }

    if (argc != 4) {
        std::fprintf(stderr,
                     "usage: %s <adt-in> <command-line> <adt-out>\n"
                     "       %s --parse-record <record>\n", argv[0], argv[0]);
        return 2;
    }

    std::vector<uint8_t> original;
    if (!read_file(argv[1], original)) return 2;
    uint64_t offset = UINT64_MAX;
    const int parsed = a2b29_parse_adt(
        original.empty() ? nullptr : original.data(), original.size(), &offset);
    std::vector<uint8_t> result = original;
    int gate = 0;
    uint64_t write_offset = UINT64_MAX;
    if (parsed) {
        gate = a2b29_write_if_gate(
            result.data(), result.size(), argv[2], &write_offset);
    }
    if (!write_file(argv[3], result)) return 2;

    if (!parsed || offset == UINT64_MAX) {
        std::printf("{\"parsed\":false,\"gate\":false,\"offset\":null}\n");
        return 0;
    }

    Observation obs{};
    ParseResult parse_result;
    if (gate && write_offset == offset && offset + kObservationSize <= result.size()) {
        parse_result = parseObservation(result.data() + offset, kObservationSize, obs);
    } else {
        uint8_t placeholder[kObservationSize] = {};
        parse_result = parseObservation(placeholder, kObservationSize, obs);
    }
    HandoffInputs in{};
    in.same_boot = true;
    in.parse_result = parse_result;
    in.observation = &obs;
    in.same_fifo_layout_observed = false;
    in.predecessor_release_observed = false;
    in.predecessor_quiescent_observed = false;
    in.firmware_enumeration_complete = false;
    in.single_owner_grant_observed = false;
    in.firmware_client_state = FirmwareClientState::Unknown;
    const HandoffAssessment a = assessHandoff(in);

    std::printf("{\"parsed\":true,\"gate\":%s,\"offset\":%llu,",
                gate ? "true" : "false",
                static_cast<unsigned long long>(offset));
    print_record(obs, parse_result, a);
    std::printf("}\n");
    return 0;
}
