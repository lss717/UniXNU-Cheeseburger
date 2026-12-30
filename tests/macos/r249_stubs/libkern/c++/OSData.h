#pragma once
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <map>
#include <string>
#include <vector>

class OSObject {
public:
    virtual ~OSObject() = default;
    void release() {}
};

class OSData : public OSObject {
public:
    std::vector<uint8_t> bytes;
    size_t getLength() const { return bytes.size(); }
    const void *getBytesNoCopy() const {
        return bytes.empty() ? nullptr : static_cast<const void *>(bytes.data());
    }
};

#define OSDynamicCast(type, object) dynamic_cast<type *>(object)

namespace r249_host {
inline std::map<std::string, OSData> &properties() {
    static std::map<std::string, OSData> values;
    return values;
}
inline bool &chosenPresent() {
    static bool present = true;
    return present;
}
inline void clearChosenProperties() { properties().clear(); }
inline void setChosenProperty(const char *name, const void *data, size_t length) {
    OSData value;
    value.bytes.resize(length);
    if (length != 0U && data != nullptr) {
        std::memcpy(value.bytes.data(), data, length);
    }
    properties()[std::string(name)] = value;
}
}  // namespace r249_host
