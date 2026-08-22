#include <mach-o/loader.h>
#include <sys/mman.h>
#include <sys/stat.h>

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <string_view>
#include <unistd.h>

int main(int argc, const char *argv[]) {
    if (argc != 4) {
        std::fprintf(stderr, "usage: %s <mach-o> <expected-id> <replacement-id>\n",
                     argv[0]);
        return 2;
    }

    int descriptor = open(argv[1], O_RDWR);
    if (descriptor < 0) {
        std::fprintf(stderr, "cannot open %s: %s\n", argv[1], std::strerror(errno));
        return 3;
    }

    struct stat metadata {};
    if (fstat(descriptor, &metadata) != 0 || metadata.st_size < 0 ||
        static_cast<size_t>(metadata.st_size) < sizeof(mach_header_64)) {
        std::fprintf(stderr, "invalid Mach-O size for %s\n", argv[1]);
        close(descriptor);
        return 4;
    }

    auto *mapping = static_cast<unsigned char *>(
        mmap(nullptr, static_cast<size_t>(metadata.st_size), PROT_READ | PROT_WRITE,
             MAP_SHARED, descriptor, 0));
    if (mapping == MAP_FAILED) {
        std::fprintf(stderr, "cannot map %s: %s\n", argv[1], std::strerror(errno));
        close(descriptor);
        return 5;
    }

    int result = 6;
    auto *header = reinterpret_cast<mach_header_64 *>(mapping);
    if (header->magic != MH_MAGIC_64) {
        std::fprintf(stderr, "%s is not a thin little-endian 64-bit Mach-O\n", argv[1]);
        goto finish;
    }

    {
        size_t commandOffset = sizeof(mach_header_64);
        const size_t commandEnd = commandOffset + header->sizeofcmds;
        if (commandEnd > static_cast<size_t>(metadata.st_size)) {
            std::fprintf(stderr, "load commands extend beyond %s\n", argv[1]);
            goto finish;
        }

        for (uint32_t index = 0; index < header->ncmds; ++index) {
            if (commandOffset + sizeof(load_command) > commandEnd) {
                std::fprintf(stderr, "truncated load command table in %s\n", argv[1]);
                goto finish;
            }

            auto *command = reinterpret_cast<load_command *>(mapping + commandOffset);
            if (command->cmdsize < sizeof(load_command) ||
                commandOffset + command->cmdsize > commandEnd) {
                std::fprintf(stderr, "invalid load command size in %s\n", argv[1]);
                goto finish;
            }

            if (command->cmd == LC_ID_DYLIB) {
                auto *dylibCommand = reinterpret_cast<dylib_command *>(command);
                const uint32_t nameOffset = dylibCommand->dylib.name.offset;
                if (nameOffset >= command->cmdsize) {
                    std::fprintf(stderr, "invalid LC_ID_DYLIB name offset in %s\n", argv[1]);
                    goto finish;
                }

                char *name = reinterpret_cast<char *>(command) + nameOffset;
                const size_t capacity = command->cmdsize - nameOffset;
                const size_t currentLength = strnlen(name, capacity);
                if (currentLength == capacity) {
                    std::fprintf(stderr, "unterminated LC_ID_DYLIB name in %s\n", argv[1]);
                    goto finish;
                }
                if (std::string_view(name, currentLength) != argv[2]) {
                    std::fprintf(stderr, "unexpected LC_ID_DYLIB in %s: %.*s\n", argv[1],
                                 static_cast<int>(currentLength), name);
                    goto finish;
                }

                const size_t replacementLength = std::strlen(argv[3]);
                if (replacementLength + 1 > capacity) {
                    std::fprintf(stderr,
                                 "replacement LC_ID_DYLIB is too long (%zu > %zu)\n",
                                 replacementLength + 1, capacity);
                    goto finish;
                }

                std::memset(name, 0, capacity);
                std::memcpy(name, argv[3], replacementLength);
                if (msync(mapping, static_cast<size_t>(metadata.st_size), MS_SYNC) != 0) {
                    std::fprintf(stderr, "cannot flush %s: %s\n", argv[1],
                                 std::strerror(errno));
                    goto finish;
                }
                result = 0;
                goto finish;
            }

            commandOffset += command->cmdsize;
        }

        std::fprintf(stderr, "LC_ID_DYLIB is absent from %s\n", argv[1]);
    }

finish:
    munmap(mapping, static_cast<size_t>(metadata.st_size));
    close(descriptor);
    return result;
}
