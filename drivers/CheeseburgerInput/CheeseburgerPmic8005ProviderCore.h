// SPDX-License-Identifier: BSD-2-Clause-Patent
// GPU-A2b.12: offline QPNP PM8005 S1 provider core.
// This is a typed, callback-only transaction layer.  It does not map SPMI,
// take the shared PMIC lock, or write hardware.  A future kernel adapter must
// bind the callbacks to the existing PmicButtons-owned SPMI controller and lane.
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "CheeseburgerGpuA2B4Core.h"

namespace cheeseburger_pmic8005 {

using cheeseburger_gpu_a2b3::ReadOutcome;
using cheeseburger_gpu_a2b4::ConfigStatus;
using cheeseburger_gpu_a2b4::Pm8005ConfigObservation;
using cheeseburger_gpu_a2b4::Pm8005ConfigReport;
using cheeseburger_gpu_a2b4::Pm8005VoltageDecode;
using cheeseburger_gpu_a2b4::decodePm8005Voltage;
using cheeseburger_gpu_a2b4::evaluatePm8005Config;
using cheeseburger_gpu_a2b4::configStatusName;

constexpr uint32_t kPm8005EnableTimeUs = 500U;
constexpr uint8_t kPm8005EnableBit = 0x80U;
constexpr uint8_t kPm8005StepMax = 3U;

enum class Pm8005WriteOutcome : uint8_t {
    Applied = 0,
    NotApplied,
    Unknown,
};

enum class Pm8005ProviderOutcome : uint8_t {
    Success = 0,
    NoChange,
    MissingIo,
    BindingBlocked,
    InvalidBaseline,
    InvalidVoltage,
    InvalidState,
    Faulted,
    ReadTimeout,
    ReadFailed,
    Conflict,
    WriteRejected,
    WriteUnknown,
    ReadbackTimeout,
    ReadbackFailed,
    ReadbackMismatch,
    TimingFailed,
};

static inline const char *providerOutcomeName(Pm8005ProviderOutcome outcome)
{
    switch (outcome) {
    case Pm8005ProviderOutcome::Success: return "success";
    case Pm8005ProviderOutcome::NoChange: return "no-change";
    case Pm8005ProviderOutcome::MissingIo: return "missing-io";
    case Pm8005ProviderOutcome::BindingBlocked: return "binding-blocked";
    case Pm8005ProviderOutcome::InvalidBaseline: return "invalid-baseline";
    case Pm8005ProviderOutcome::InvalidVoltage: return "invalid-voltage";
    case Pm8005ProviderOutcome::InvalidState: return "invalid-state";
    case Pm8005ProviderOutcome::Faulted: return "faulted";
    case Pm8005ProviderOutcome::ReadTimeout: return "read-timeout";
    case Pm8005ProviderOutcome::ReadFailed: return "read-failed";
    case Pm8005ProviderOutcome::Conflict: return "conflict";
    case Pm8005ProviderOutcome::WriteRejected: return "write-rejected";
    case Pm8005ProviderOutcome::WriteUnknown: return "write-unknown";
    case Pm8005ProviderOutcome::ReadbackTimeout: return "readback-timeout";
    case Pm8005ProviderOutcome::ReadbackFailed: return "readback-failed";
    case Pm8005ProviderOutcome::ReadbackMismatch: return "readback-mismatch";
    case Pm8005ProviderOutcome::TimingFailed: return "timing-failed";
    default: return "invalid";
    }
}

// These are explicit ownership/mapping facts supplied by the existing
// PmicButtons/SPMI owner.  They are not inferred from a successful read or a
// DT node.  In particular, the identity must already be FTS426 (type 0x1c /
// subtype 0x0a) and PPID 0x514 must have exactly one EE0 APID mapping.
struct Pm8005OwnerBinding {
    bool shared_spmi_owner_ready;
    bool shared_lock_and_lane_ready;
    bool unique_ppid_514_ee0_mapping;
    bool fts426_identity_verified;
    bool external_consumer_state_known;
};

struct Pm8005ProviderIo {
    void *context;
    ReadOutcome (*read_voltage_pair)(void *context, uint8_t *lsb, uint8_t *msb);
    ReadOutcome (*read_mode)(void *context, uint8_t *raw);
    ReadOutcome (*read_enable)(void *context, uint8_t *raw);
    ReadOutcome (*read_upper_limit_pair)(void *context, uint8_t *lsb, uint8_t *msb);
    ReadOutcome (*read_step)(void *context, uint8_t *raw);
    Pm8005WriteOutcome (*write_voltage_pair)(void *context, uint8_t lsb, uint8_t msb);
    Pm8005WriteOutcome (*write_enable)(void *context, uint8_t raw);
    bool (*wait_us)(void *context, uint32_t microseconds);
};

struct Pm8005ProviderStats {
    bool armed;
    bool faulted;
    bool enable_requested;
    bool own_enable;
    bool own_voltage;
    uint8_t baseline_enable_raw;
    uint8_t expected_enable_raw;
    uint16_t baseline_voltage_mv;
    uint16_t target_voltage_mv;
    uint16_t expected_voltage_mv;
    uint32_t baseline_voltage_uv;
    uint32_t target_voltage_uv;
    uint32_t read_calls;
    uint32_t write_transactions;
    uint32_t write_bytes_attempted;
    uint32_t write_applied;
    uint32_t write_not_applied;
    uint32_t write_unknown;
    uint32_t wait_calls;
    uint32_t last_wait_us;
};

static inline uint8_t providerLowByte(uint16_t value)
{
    return static_cast<uint8_t>(value & 0xffU);
}

static inline uint8_t providerHighByte(uint16_t value)
{
    return static_cast<uint8_t>((value >> 8U) & 0xffU);
}

static inline uint32_t providerSlewDelayUs(uint32_t from_uv, uint32_t to_uv,
                                           uint32_t slew_uv_per_us)
{
    if (slew_uv_per_us == 0U || from_uv == to_uv) return 0U;
    const uint32_t delta = from_uv > to_uv ? from_uv - to_uv : to_uv - from_uv;
    return (delta + slew_uv_per_us - 1U) / slew_uv_per_us;
}

// A transaction-scoped PM8005 S1 provider.  The owner delegates one GPU lease
// to this object; it is not a global regulator framework and never creates a
// second SPMI owner.  Every read/write reaches hardware only through the
// injected callbacks.  Any runtime failure latches `faulted` so the caller
// cannot blindly retry; readback and timing failures preserve the conservative
// own-enable/own-voltage flags for retention decisions.
class Pm8005S1ProviderCore {
public:
    explicit Pm8005S1ProviderCore(const Pm8005ProviderIo &io)
        : io_(io), armed_(false), faulted_(false), enable_requested_(false),
          own_enable_(false), voltage_requested_(false), own_voltage_(false),
          baseline_enable_raw_(0U), expected_enable_raw_(0U),
          baseline_voltage_mv_(0U), target_voltage_mv_(0U),
          expected_voltage_mv_(0U), baseline_voltage_uv_(0U),
          target_voltage_uv_(0U), baseline_report_(), baseline_observation_(),
          read_calls_(0U), write_transactions_(0U), write_bytes_attempted_(0U),
          write_applied_(0U), write_not_applied_(0U), write_unknown_(0U),
          wait_calls_(0U), last_wait_us_(0U)
    {
    }

    bool readsReady() const
    {
        return io_.read_voltage_pair != nullptr && io_.read_mode != nullptr &&
               io_.read_enable != nullptr && io_.read_upper_limit_pair != nullptr &&
               io_.read_step != nullptr;
    }

    bool ioReady() const
    {
        return readsReady() && io_.write_voltage_pair != nullptr &&
               io_.write_enable != nullptr && io_.wait_us != nullptr;
    }

    // Read the whitelisted PM8005 S1 snapshot using one callback per register
    // group.  No PMIC write is performed.
    Pm8005ProviderOutcome capture(Pm8005ConfigObservation *observation)
    {
        if (observation == nullptr || !readsReady())
            return Pm8005ProviderOutcome::MissingIo;
        memset(observation, 0, sizeof(*observation));
        observation->voltage_read = readVoltagePair(&observation->voltage_lsb,
                                                     &observation->voltage_msb);
        if (observation->voltage_read != ReadOutcome::Ok)
            return readFailure(observation->voltage_read);
        observation->mode_read = readMode(&observation->mode_raw);
        if (observation->mode_read != ReadOutcome::Ok)
            return readFailure(observation->mode_read);
        observation->enable_read = readEnable(&observation->enable_raw);
        if (observation->enable_read != ReadOutcome::Ok)
            return readFailure(observation->enable_read);
        observation->upper_limit_read = readUpperLimitPair(&observation->upper_limit_lsb,
                                                            &observation->upper_limit_msb);
        if (observation->upper_limit_read != ReadOutcome::Ok)
            return readFailure(observation->upper_limit_read);
        observation->step_read = readStep(&observation->step_raw);
        if (observation->step_read != ReadOutcome::Ok)
            return readFailure(observation->step_read);
        return Pm8005ProviderOutcome::Success;
    }

    // Arm one provider transaction from an already-captured snapshot.  The
    // snapshot is evaluated with the pinned A2b.4 decoder; malformed or
    // incompatible baselines never reach a write.
    Pm8005ProviderOutcome arm(const Pm8005OwnerBinding &binding,
                              const Pm8005ConfigObservation &baseline)
    {
        if (armed_) return Pm8005ProviderOutcome::InvalidState;
        if (!ioReady()) return Pm8005ProviderOutcome::MissingIo;
        if (!binding.shared_spmi_owner_ready ||
            !binding.shared_lock_and_lane_ready ||
            !binding.unique_ppid_514_ee0_mapping ||
            !binding.fts426_identity_verified ||
            !binding.external_consumer_state_known) {
            return Pm8005ProviderOutcome::BindingBlocked;
        }
        const Pm8005ConfigReport report = evaluatePm8005Config(baseline);
        if (!report.mandatory_reads_ok || !report.step_read_ok ||
            !report.hardware_config_valid || !report.board_config_compatible ||
            report.step.slew_uv_per_us == 0U) {
            return Pm8005ProviderOutcome::InvalidBaseline;
        }
        if (report.status != ConfigStatus::Disabled &&
            report.status != ConfigStatus::Ok) {
            return Pm8005ProviderOutcome::InvalidBaseline;
        }
        baseline_observation_ = baseline;
        baseline_report_ = report;
        baseline_enable_raw_ = baseline.enable_raw;
        expected_enable_raw_ = baseline.enable_raw;
        baseline_voltage_mv_ = report.voltage.raw;
        baseline_voltage_uv_ = report.voltage.uv;
        expected_voltage_mv_ = report.voltage.raw;
        armed_ = true;
        return Pm8005ProviderOutcome::Success;
    }

    // This method is shaped like the A2b.9 PM8005 provider callback: enable
    // true acquires our own bit, enable false only releases our own bit.  A
    // pre-existing hardware-enabled baseline is preserved and cannot be
    // disabled by this transaction.
    Pm8005ProviderOutcome setEnabled(bool enabled)
    {
        if (!armed_) return Pm8005ProviderOutcome::InvalidState;
        if (faulted_) return Pm8005ProviderOutcome::Faulted;
        return enabled ? acquireEnable() : releaseEnable();
    }

    // setVoltage(target) applies the target; calling it with the baseline
    // voltage while our target is held performs the inverse restore.  It is
    // deliberately not a general-purpose regulator API.
    Pm8005ProviderOutcome setVoltage(uint32_t target_uv)
    {
        if (!armed_) return Pm8005ProviderOutcome::InvalidState;
        if (faulted_) return Pm8005ProviderOutcome::Faulted;
        if (!validTarget(target_uv)) return Pm8005ProviderOutcome::InvalidVoltage;
        if (own_voltage_) {
            if (target_uv != baseline_voltage_uv_)
                return Pm8005ProviderOutcome::InvalidState;
            return restoreVoltage();
        }
        if (voltage_requested_) {
            return target_uv == target_voltage_uv_
                       ? Pm8005ProviderOutcome::NoChange
                       : Pm8005ProviderOutcome::InvalidState;
        }
        if (target_uv == baseline_voltage_uv_) {
            voltage_requested_ = true;
            target_voltage_uv_ = target_uv;
            target_voltage_mv_ = static_cast<uint16_t>(target_uv / 1000U);
            return Pm8005ProviderOutcome::NoChange;
        }
        return acquireVoltage(target_uv);
    }

    Pm8005ProviderStats stats() const
    {
        Pm8005ProviderStats out;
        memset(&out, 0, sizeof(out));
        out.armed = armed_;
        out.faulted = faulted_;
        out.enable_requested = enable_requested_;
        out.own_enable = own_enable_;
        out.own_voltage = own_voltage_;
        out.baseline_enable_raw = baseline_enable_raw_;
        out.expected_enable_raw = expected_enable_raw_;
        out.baseline_voltage_mv = baseline_voltage_mv_;
        out.target_voltage_mv = target_voltage_mv_;
        out.expected_voltage_mv = expected_voltage_mv_;
        out.baseline_voltage_uv = baseline_voltage_uv_;
        out.target_voltage_uv = target_voltage_uv_;
        out.read_calls = read_calls_;
        out.write_transactions = write_transactions_;
        out.write_bytes_attempted = write_bytes_attempted_;
        out.write_applied = write_applied_;
        out.write_not_applied = write_not_applied_;
        out.write_unknown = write_unknown_;
        out.wait_calls = wait_calls_;
        out.last_wait_us = last_wait_us_;
        return out;
    }

private:
    static Pm8005ProviderOutcome readFailure(ReadOutcome outcome)
    {
        if (outcome == ReadOutcome::Timeout) return Pm8005ProviderOutcome::ReadTimeout;
        return Pm8005ProviderOutcome::ReadFailed;
    }

    ReadOutcome readVoltagePair(uint8_t *lsb, uint8_t *msb)
    {
        ++read_calls_;
        if (io_.read_voltage_pair == nullptr || lsb == nullptr || msb == nullptr)
            return ReadOutcome::Failed;
        return io_.read_voltage_pair(io_.context, lsb, msb);
    }

    ReadOutcome readMode(uint8_t *raw)
    {
        ++read_calls_;
        if (io_.read_mode == nullptr || raw == nullptr) return ReadOutcome::Failed;
        return io_.read_mode(io_.context, raw);
    }

    ReadOutcome readEnable(uint8_t *raw)
    {
        ++read_calls_;
        if (io_.read_enable == nullptr || raw == nullptr) return ReadOutcome::Failed;
        return io_.read_enable(io_.context, raw);
    }

    ReadOutcome readUpperLimitPair(uint8_t *lsb, uint8_t *msb)
    {
        ++read_calls_;
        if (io_.read_upper_limit_pair == nullptr || lsb == nullptr || msb == nullptr)
            return ReadOutcome::Failed;
        return io_.read_upper_limit_pair(io_.context, lsb, msb);
    }

    ReadOutcome readStep(uint8_t *raw)
    {
        ++read_calls_;
        if (io_.read_step == nullptr || raw == nullptr) return ReadOutcome::Failed;
        return io_.read_step(io_.context, raw);
    }

    Pm8005ProviderOutcome writeVoltage(uint8_t lsb, uint8_t msb)
    {
        ++write_transactions_;
        write_bytes_attempted_ += 2U;
        const Pm8005WriteOutcome w = io_.write_voltage_pair(io_.context, lsb, msb);
        if (w == Pm8005WriteOutcome::Applied) {
            ++write_applied_;
            return Pm8005ProviderOutcome::Success;
        }
        if (w == Pm8005WriteOutcome::NotApplied) {
            ++write_not_applied_;
            faulted_ = true;
            return Pm8005ProviderOutcome::WriteRejected;
        }
        if (w == Pm8005WriteOutcome::Unknown) {
            ++write_unknown_;
            faulted_ = true;
            return Pm8005ProviderOutcome::WriteUnknown;
        }
        ++write_unknown_;  // invalid adapter result is never treated as applied
        faulted_ = true;
        return Pm8005ProviderOutcome::WriteUnknown;
    }

    Pm8005ProviderOutcome writeEnable(uint8_t raw)
    {
        ++write_transactions_;
        ++write_bytes_attempted_;
        const Pm8005WriteOutcome w = io_.write_enable(io_.context, raw);
        if (w == Pm8005WriteOutcome::Applied) {
            ++write_applied_;
            return Pm8005ProviderOutcome::Success;
        }
        if (w == Pm8005WriteOutcome::NotApplied) {
            ++write_not_applied_;
            faulted_ = true;
            return Pm8005ProviderOutcome::WriteRejected;
        }
        if (w == Pm8005WriteOutcome::Unknown) {
            ++write_unknown_;
            faulted_ = true;
            return Pm8005ProviderOutcome::WriteUnknown;
        }
        ++write_unknown_;  // invalid adapter result is never treated as applied
        faulted_ = true;
        return Pm8005ProviderOutcome::WriteUnknown;
    }

    bool validTarget(uint32_t uv) const
    {
        if ((uv % cheeseburger_gpu_a2b4::kFtsmps426StepUv) != 0U) return false;
        if (uv < cheeseburger_gpu_a2b4::kPm8005Pvt1MinUv ||
            uv > cheeseburger_gpu_a2b4::kPm8005Pvt1MaxUv) return false;
        if (!baseline_report_.upper_limit.hardware_range_ok) return false;
        return uv <= baseline_report_.upper_limit.uv;
    }

    bool waitUs(uint32_t delay_us)
    {
        if (delay_us == 0U) return true;
        ++wait_calls_;
        last_wait_us_ = delay_us;
        return io_.wait_us != nullptr && io_.wait_us(io_.context, delay_us);
    }

    Pm8005ProviderOutcome acquireEnable()
    {
        if (enable_requested_) return Pm8005ProviderOutcome::NoChange;
        uint8_t raw = 0U;
        const ReadOutcome rr = readEnable(&raw);
        if (rr != ReadOutcome::Ok) {
            faulted_ = true;
            return readFailure(rr);
        }
        if (raw != expected_enable_raw_) {
            faulted_ = true;
            return Pm8005ProviderOutcome::Conflict;
        }
        if (baseline_report_.software_enabled) {
            if ((raw & kPm8005EnableBit) == 0U) {
                faulted_ = true;
                return Pm8005ProviderOutcome::Conflict;
            }
            enable_requested_ = true;
            return Pm8005ProviderOutcome::NoChange;
        }
        if ((raw & kPm8005EnableBit) != 0U) {
            faulted_ = true;
            return Pm8005ProviderOutcome::Conflict;
        }
        const uint8_t next = static_cast<uint8_t>(raw | kPm8005EnableBit);
        const Pm8005ProviderOutcome wr = writeEnable(next);
        if (wr != Pm8005ProviderOutcome::Success) {
            if (wr == Pm8005ProviderOutcome::WriteUnknown) own_enable_ = true;
            enable_requested_ = wr == Pm8005ProviderOutcome::WriteUnknown;
            return wr;
        }
        own_enable_ = true;
        enable_requested_ = true;
        uint8_t rb = 0U;
        const ReadOutcome rr2 = readEnable(&rb);
        if (rr2 != ReadOutcome::Ok) {
            faulted_ = true;
            return rr2 == ReadOutcome::Timeout
                       ? Pm8005ProviderOutcome::ReadbackTimeout
                       : Pm8005ProviderOutcome::ReadbackFailed;
        }
        if (rb != next) {
            faulted_ = true;
            return Pm8005ProviderOutcome::ReadbackMismatch;
        }
        expected_enable_raw_ = rb;
        if (!waitUs(kPm8005EnableTimeUs)) {
            faulted_ = true;
            return Pm8005ProviderOutcome::TimingFailed;
        }
        return Pm8005ProviderOutcome::Success;
    }

    Pm8005ProviderOutcome releaseEnable()
    {
        if (!enable_requested_) return Pm8005ProviderOutcome::NoChange;
        if (!own_enable_) {
            faulted_ = true;
            return Pm8005ProviderOutcome::Conflict;
        }
        if (baseline_report_.software_enabled) {
            faulted_ = true;
            return Pm8005ProviderOutcome::Conflict;
        }
        uint8_t raw = 0U;
        const ReadOutcome rr = readEnable(&raw);
        if (rr != ReadOutcome::Ok) {
            faulted_ = true;
            return readFailure(rr);
        }
        if (raw != expected_enable_raw_) {
            faulted_ = true;
            return Pm8005ProviderOutcome::Conflict;
        }
        const uint8_t next = static_cast<uint8_t>(raw & ~kPm8005EnableBit);
        const Pm8005ProviderOutcome wr = writeEnable(next);
        if (wr != Pm8005ProviderOutcome::Success) return wr;
        uint8_t rb = 0U;
        const ReadOutcome rr2 = readEnable(&rb);
        if (rr2 != ReadOutcome::Ok) {
            faulted_ = true;
            return rr2 == ReadOutcome::Timeout
                       ? Pm8005ProviderOutcome::ReadbackTimeout
                       : Pm8005ProviderOutcome::ReadbackFailed;
        }
        if (rb != next) {
            faulted_ = true;
            return Pm8005ProviderOutcome::ReadbackMismatch;
        }
        own_enable_ = false;
        enable_requested_ = false;
        expected_enable_raw_ = rb;
        return Pm8005ProviderOutcome::Success;
    }

    Pm8005ProviderOutcome acquireVoltage(uint32_t target_uv)
    {
        uint8_t lsb = 0U, msb = 0U;
        const ReadOutcome rr = readVoltagePair(&lsb, &msb);
        if (rr != ReadOutcome::Ok) {
            faulted_ = true;
            return readFailure(rr);
        }
        const Pm8005VoltageDecode current = decodePm8005Voltage(lsb, msb);
        if (current.raw != expected_voltage_mv_ || !current.hardware_range_ok ||
            !current.board_range_ok) {
            faulted_ = true;
            return Pm8005ProviderOutcome::Conflict;
        }
        const uint16_t target_mv = static_cast<uint16_t>(target_uv / 1000U);
        const uint8_t target_lsb = providerLowByte(target_mv);
        const uint8_t target_msb = providerHighByte(target_mv);
        const Pm8005ProviderOutcome wr = writeVoltage(target_lsb, target_msb);
        if (wr != Pm8005ProviderOutcome::Success) {
            if (wr == Pm8005ProviderOutcome::WriteUnknown) {
                own_voltage_ = true;
                voltage_requested_ = true;
                target_voltage_uv_ = target_uv;
                target_voltage_mv_ = target_mv;
                expected_voltage_mv_ = target_mv;
            }
            return wr;
        }
        own_voltage_ = true;
        voltage_requested_ = true;
        target_voltage_uv_ = target_uv;
        target_voltage_mv_ = target_mv;
        expected_voltage_mv_ = target_mv;
        uint8_t rb_lsb = 0U, rb_msb = 0U;
        const ReadOutcome rr2 = readVoltagePair(&rb_lsb, &rb_msb);
        if (rr2 != ReadOutcome::Ok) {
            faulted_ = true;
            return rr2 == ReadOutcome::Timeout
                       ? Pm8005ProviderOutcome::ReadbackTimeout
                       : Pm8005ProviderOutcome::ReadbackFailed;
        }
        const Pm8005VoltageDecode readback = decodePm8005Voltage(rb_lsb, rb_msb);
        if (readback.raw != target_mv || readback.uv != target_uv) {
            faulted_ = true;
            return Pm8005ProviderOutcome::ReadbackMismatch;
        }
        const uint32_t delay = providerSlewDelayUs(baseline_voltage_uv_, target_uv,
                                                   baseline_report_.step.slew_uv_per_us);
        if (!waitUs(delay)) {
            faulted_ = true;
            return Pm8005ProviderOutcome::TimingFailed;
        }
        return Pm8005ProviderOutcome::Success;
    }

    Pm8005ProviderOutcome restoreVoltage()
    {
        uint8_t lsb = 0U, msb = 0U;
        const ReadOutcome rr = readVoltagePair(&lsb, &msb);
        if (rr != ReadOutcome::Ok) {
            faulted_ = true;
            return readFailure(rr);
        }
        const Pm8005VoltageDecode current = decodePm8005Voltage(lsb, msb);
        if (current.raw != target_voltage_mv_ || current.uv != target_voltage_uv_) {
            faulted_ = true;
            return Pm8005ProviderOutcome::Conflict;
        }
        const uint8_t base_lsb = providerLowByte(baseline_voltage_mv_);
        const uint8_t base_msb = providerHighByte(baseline_voltage_mv_);
        const Pm8005ProviderOutcome wr = writeVoltage(base_lsb, base_msb);
        if (wr != Pm8005ProviderOutcome::Success) return wr;
        expected_voltage_mv_ = baseline_voltage_mv_;
        uint8_t rb_lsb = 0U, rb_msb = 0U;
        const ReadOutcome rr2 = readVoltagePair(&rb_lsb, &rb_msb);
        if (rr2 != ReadOutcome::Ok) {
            faulted_ = true;
            return rr2 == ReadOutcome::Timeout
                       ? Pm8005ProviderOutcome::ReadbackTimeout
                       : Pm8005ProviderOutcome::ReadbackFailed;
        }
        const Pm8005VoltageDecode readback = decodePm8005Voltage(rb_lsb, rb_msb);
        if (readback.raw != baseline_voltage_mv_ || readback.uv != baseline_voltage_uv_) {
            faulted_ = true;
            return Pm8005ProviderOutcome::ReadbackMismatch;
        }
        const uint32_t delay = providerSlewDelayUs(target_voltage_uv_, baseline_voltage_uv_,
                                                   baseline_report_.step.slew_uv_per_us);
        if (!waitUs(delay)) {
            faulted_ = true;
            return Pm8005ProviderOutcome::TimingFailed;
        }
        own_voltage_ = false;
        voltage_requested_ = false;
        expected_voltage_mv_ = baseline_voltage_mv_;
        return Pm8005ProviderOutcome::Success;
    }

    Pm8005ProviderIo io_;
    bool armed_;
    bool faulted_;
    bool enable_requested_;
    bool own_enable_;
    bool voltage_requested_;
    bool own_voltage_;
    uint8_t baseline_enable_raw_;
    uint8_t expected_enable_raw_;
    uint16_t baseline_voltage_mv_;
    uint16_t target_voltage_mv_;
    uint16_t expected_voltage_mv_;
    uint32_t baseline_voltage_uv_;
    uint32_t target_voltage_uv_;
    Pm8005ConfigReport baseline_report_;
    Pm8005ConfigObservation baseline_observation_;
    uint32_t read_calls_;
    uint32_t write_transactions_;
    uint32_t write_bytes_attempted_;
    uint32_t write_applied_;
    uint32_t write_not_applied_;
    uint32_t write_unknown_;
    uint32_t wait_calls_;
    uint32_t last_wait_us_;
};

}  // namespace cheeseburger_pmic8005
