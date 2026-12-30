#pragma once
#include <libkern/c++/OSData.h>

class IORegistryEntry : public OSObject {
public:
    static IORegistryEntry *fromPath(const char *path, const char *plane) {
        (void)plane;
        static IORegistryEntry chosen;
        if (std::strcmp(path, "/chosen") != 0) { return nullptr; }
        return r249_host::chosenPresent() ? &chosen : nullptr;
    }
    OSObject *getProperty(const char *name) {
        auto it = r249_host::properties().find(std::string(name));
        return it == r249_host::properties().end() ? nullptr : &it->second;
    }
    void release() {}
};

inline const char *gIODTPlane = "IODeviceTree";
