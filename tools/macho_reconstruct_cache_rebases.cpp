#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <sys/stat.h>

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <set>
#include <tuple>
#include <vector>
#include <unistd.h>

namespace {

constexpr uint8_t kOpcodeMask = 0xF0;
constexpr uint8_t kImmediateMask = 0x0F;
constexpr uint8_t kBindSetSegmentAndOffset = 0x70;
constexpr uint64_t kPageSize = 0x4000;

struct Segment {
    uint64_t vmAddress = 0;
    uint64_t vmSize = 0;
    uint64_t fileOffset = 0;
    uint64_t fileSize = 0;
};

struct SectionRange {
    uint64_t fileOffset = 0;
    uint64_t size = 0;
};

struct RebaseLocation {
    uint8_t segmentIndex = 0;
    uint64_t segmentOffset = 0;
    uint64_t fileOffset = 0;
};

bool rangeFits(uint64_t offset, uint64_t size, uint64_t containerSize) {
    return offset <= containerSize && size <= containerSize - offset;
}

bool readFile(const char *path, std::vector<uint8_t> &bytes) {
    int descriptor = open(path, O_RDONLY);
    if (descriptor < 0) {
        return false;
    }
    struct stat metadata {};
    if (fstat(descriptor, &metadata) != 0 || metadata.st_size < 0) {
        close(descriptor);
        return false;
    }
    bytes.resize(static_cast<size_t>(metadata.st_size));
    size_t completed = 0;
    while (completed < bytes.size()) {
        const ssize_t amount = pread(descriptor, bytes.data() + completed,
                                     bytes.size() - completed,
                                     static_cast<off_t>(completed));
        if (amount <= 0) {
            close(descriptor);
            return false;
        }
        completed += static_cast<size_t>(amount);
    }
    close(descriptor);
    return true;
}

bool writeFile(const char *path, const std::vector<uint8_t> &bytes) {
    int descriptor = open(path, O_RDWR | O_TRUNC);
    if (descriptor < 0) {
        return false;
    }
    size_t completed = 0;
    while (completed < bytes.size()) {
        const ssize_t amount = pwrite(descriptor, bytes.data() + completed,
                                      bytes.size() - completed,
                                      static_cast<off_t>(completed));
        if (amount <= 0) {
            close(descriptor);
            return false;
        }
        completed += static_cast<size_t>(amount);
    }
    const bool success = fsync(descriptor) == 0;
    close(descriptor);
    return success;
}

bool readUleb(uint8_t *&cursor, uint8_t *end, uint64_t &value) {
    value = 0;
    unsigned shift = 0;
    while (cursor < end && shift < 64) {
        const uint8_t byte = *cursor++;
        value |= static_cast<uint64_t>(byte & 0x7F) << shift;
        if ((byte & 0x80) == 0) {
            return true;
        }
        shift += 7;
    }
    return false;
}

bool skipCString(uint8_t *&cursor, uint8_t *end) {
    while (cursor < end) {
        if (*cursor++ == 0) {
            return true;
        }
    }
    return false;
}

bool addBindLocation(uint8_t segmentIndex, uint64_t segmentOffset,
                     const std::vector<Segment> &segments,
                     std::set<uint64_t> &locations) {
    if (segmentIndex >= segments.size()) {
        return false;
    }
    const Segment &segment = segments[segmentIndex];
    if (segmentOffset + sizeof(uint64_t) > segment.fileSize) {
        return false;
    }
    locations.insert(segment.fileOffset + segmentOffset);
    return true;
}

bool collectBindLocations(uint8_t *start, size_t size,
                          const std::vector<Segment> &segments,
                          std::set<uint64_t> &locations) {
    uint8_t *cursor = start;
    uint8_t *end = start + size;
    uint8_t segmentIndex = 0;
    uint64_t segmentOffset = 0;
    while (cursor < end) {
        const uint8_t value = *cursor++;
        const uint8_t opcode = value & kOpcodeMask;
        const uint8_t immediate = value & kImmediateMask;
        uint64_t operand = 0;
        switch (opcode) {
            case 0x00:
            case 0x10:
            case 0x30:
            case 0x50:
                break;
            case 0x20:
            case 0x60:
                if (!readUleb(cursor, end, operand)) {
                    return false;
                }
                break;
            case 0x40:
                if (!skipCString(cursor, end)) {
                    return false;
                }
                break;
            case kBindSetSegmentAndOffset:
                segmentIndex = immediate;
                if (!readUleb(cursor, end, segmentOffset)) {
                    return false;
                }
                break;
            case 0x80:
                if (!readUleb(cursor, end, operand)) {
                    return false;
                }
                segmentOffset += operand;
                break;
            case 0x90:
                if (!addBindLocation(segmentIndex, segmentOffset, segments, locations)) {
                    return false;
                }
                segmentOffset += sizeof(uint64_t);
                break;
            case 0xA0:
                if (!readUleb(cursor, end, operand) ||
                    !addBindLocation(segmentIndex, segmentOffset, segments, locations)) {
                    return false;
                }
                segmentOffset += sizeof(uint64_t) + operand;
                break;
            case 0xB0:
                if (!addBindLocation(segmentIndex, segmentOffset, segments, locations)) {
                    return false;
                }
                segmentOffset += sizeof(uint64_t) +
                                 static_cast<uint64_t>(immediate) * sizeof(uint64_t);
                break;
            case 0xC0: {
                uint64_t count = 0;
                uint64_t skip = 0;
                if (!readUleb(cursor, end, count) || !readUleb(cursor, end, skip)) {
                    return false;
                }
                for (uint64_t index = 0; index < count; ++index) {
                    if (!addBindLocation(segmentIndex, segmentOffset, segments, locations)) {
                        return false;
                    }
                    segmentOffset += sizeof(uint64_t) + skip;
                }
                break;
            }
            case 0xD0:
                return false;
            default:
                return false;
        }
    }
    return true;
}

void appendUleb(std::vector<uint8_t> &bytes, uint64_t value) {
    do {
        uint8_t byte = value & 0x7F;
        value >>= 7;
        if (value != 0) {
            byte |= 0x80;
        }
        bytes.push_back(byte);
    } while (value != 0);
}

bool targetIsInternal(uint64_t target, const std::vector<Segment> &segments) {
    const uint64_t untaggedTarget = target & 0x7FFFFFFFFFFFFFFFULL;
    for (const Segment &segment : segments) {
        if (untaggedTarget >= segment.vmAddress &&
            untaggedTarget < segment.vmAddress + segment.vmSize) {
            return true;
        }
    }
    return false;
}

}  // namespace

int main(int argc, const char *argv[]) {
    if (argc != 3) {
        std::fprintf(stderr, "usage: %s <raw-cache-extract> <slide-decoded-extract>\n",
                     argv[0]);
        return 2;
    }

    std::vector<uint8_t> raw;
    std::vector<uint8_t> decoded;
    if (!readFile(argv[1], raw) || !readFile(argv[2], decoded)) {
        std::fprintf(stderr, "cannot read input Mach-O files\n");
        return 3;
    }
    if (raw.size() != decoded.size() || decoded.size() < sizeof(mach_header_64)) {
        std::fprintf(stderr, "raw and decoded Mach-O files have incompatible sizes\n");
        return 4;
    }

    auto *header = reinterpret_cast<mach_header_64 *>(decoded.data());
    if (header->magic != MH_MAGIC_64) {
        std::fprintf(stderr, "decoded input is not a thin little-endian 64-bit Mach-O\n");
        return 5;
    }

    const uint64_t commandsStart = sizeof(mach_header_64);
    const uint64_t commandsEnd = commandsStart + header->sizeofcmds;
    if (commandsEnd > decoded.size()) {
        std::fprintf(stderr, "load commands extend beyond decoded input\n");
        return 6;
    }

    std::vector<Segment> segments;
    std::vector<SectionRange> sections;
    symtab_command *symbolTable = nullptr;
    dyld_info_command *dyldInfo = nullptr;
    segment_command_64 *linkedit = nullptr;
    segment_command_64 *text = nullptr;

    uint64_t commandOffset = commandsStart;
    for (uint32_t index = 0; index < header->ncmds; ++index) {
        auto *command = reinterpret_cast<load_command *>(decoded.data() + commandOffset);
        if (command->cmdsize < sizeof(load_command) ||
            commandOffset + command->cmdsize > commandsEnd) {
            std::fprintf(stderr, "invalid load command in decoded input\n");
            return 7;
        }
        if (command->cmd == LC_SEGMENT_64) {
            auto *segmentCommand = reinterpret_cast<segment_command_64 *>(command);
            Segment segment;
            segment.vmAddress = segmentCommand->vmaddr;
            segment.vmSize = segmentCommand->vmsize;
            segment.fileOffset = segmentCommand->fileoff;
            segment.fileSize = segmentCommand->filesize;
            segments.push_back(segment);
            if (std::strncmp(segmentCommand->segname, "__TEXT",
                             sizeof(segmentCommand->segname)) == 0) {
                text = segmentCommand;
            } else if (std::strncmp(segmentCommand->segname, "__LINKEDIT",
                                    sizeof(segmentCommand->segname)) == 0) {
                linkedit = segmentCommand;
            }

            auto *section = reinterpret_cast<section_64 *>(segmentCommand + 1);
            for (uint32_t sectionIndex = 0; sectionIndex < segmentCommand->nsects;
                 ++sectionIndex) {
                const uint32_t type = section[sectionIndex].flags & SECTION_TYPE;
                if (section[sectionIndex].offset != 0 && type != S_ZEROFILL &&
                    type != S_GB_ZEROFILL && type != S_THREAD_LOCAL_ZEROFILL) {
                    sections.push_back(
                        {section[sectionIndex].offset, section[sectionIndex].size});
                }
            }
        } else if (command->cmd == LC_SYMTAB) {
            symbolTable = reinterpret_cast<symtab_command *>(command);
        } else if (command->cmd == LC_DYLD_INFO ||
                   command->cmd == LC_DYLD_INFO_ONLY) {
            dyldInfo = reinterpret_cast<dyld_info_command *>(command);
        }
        commandOffset += command->cmdsize;
    }

    if (segments.empty() || segments.size() > 15 || text == nullptr ||
        linkedit == nullptr || dyldInfo == nullptr || symbolTable == nullptr ||
        dyldInfo->rebase_size != 0) {
        std::fprintf(stderr, "unsupported decoded Mach-O layout\n");
        return 8;
    }

    std::set<uint64_t> bindLocations;
    auto collectStream = [&](uint32_t offset, uint32_t size) {
        return rangeFits(offset, size, decoded.size()) &&
               collectBindLocations(decoded.data() + offset, size, segments,
                                    bindLocations);
    };
    if (!collectStream(dyldInfo->bind_off, dyldInfo->bind_size) ||
        !collectStream(dyldInfo->weak_bind_off, dyldInfo->weak_bind_size) ||
        !collectStream(dyldInfo->lazy_bind_off, dyldInfo->lazy_bind_size)) {
        std::fprintf(stderr, "cannot enumerate bind locations\n");
        return 9;
    }

    const int64_t addressDelta =
        -static_cast<int64_t>(text->vmaddr & (kPageSize - 1));
    std::vector<RebaseLocation> rebases;
    for (const SectionRange &section : sections) {
        if (!rangeFits(section.fileOffset, section.size, decoded.size())) {
            std::fprintf(stderr, "section extends beyond decoded input\n");
            return 10;
        }
        const uint64_t sectionEnd = section.fileOffset + section.size;
        for (uint64_t fileOffset = section.fileOffset;
             fileOffset + sizeof(uint64_t) <= sectionEnd;
             fileOffset += sizeof(uint64_t)) {
            if (std::memcmp(raw.data() + fileOffset, decoded.data() + fileOffset,
                            sizeof(uint64_t)) == 0) {
                continue;
            }
            if (bindLocations.count(fileOffset) != 0) {
                continue;
            }

            uint64_t target = 0;
            std::memcpy(&target, decoded.data() + fileOffset, sizeof(target));
            if (!targetIsInternal(target, segments)) {
                std::fprintf(stderr,
                             "unbound cache pointer at file offset 0x%llx targets 0x%llx\n",
                             static_cast<unsigned long long>(fileOffset),
                             static_cast<unsigned long long>(target));
                return 11;
            }

            bool foundSegment = false;
            for (uint8_t segmentIndex = 0; segmentIndex < segments.size();
                 ++segmentIndex) {
                const Segment &segment = segments[segmentIndex];
                if (fileOffset >= segment.fileOffset &&
                    fileOffset + sizeof(uint64_t) <=
                        segment.fileOffset + segment.fileSize) {
                    rebases.push_back({segmentIndex, fileOffset - segment.fileOffset,
                                       fileOffset});
                    foundSegment = true;
                    break;
                }
            }
            if (!foundSegment) {
                std::fprintf(stderr, "cache pointer is outside a file-backed segment\n");
                return 12;
            }

            target += static_cast<uint64_t>(addressDelta);
            std::memcpy(decoded.data() + fileOffset, &target, sizeof(target));
        }
    }

    if (rebases.empty()) {
        std::fprintf(stderr, "no internal cache rebases were reconstructed\n");
        return 13;
    }
    std::sort(rebases.begin(), rebases.end(),
              [](const RebaseLocation &left, const RebaseLocation &right) {
                  return std::tie(left.segmentIndex, left.segmentOffset) <
                         std::tie(right.segmentIndex, right.segmentOffset);
              });

    commandOffset = commandsStart;
    for (uint32_t index = 0; index < header->ncmds; ++index) {
        auto *command = reinterpret_cast<load_command *>(decoded.data() + commandOffset);
        if (command->cmd == LC_SEGMENT_64) {
            auto *segment = reinterpret_cast<segment_command_64 *>(command);
            segment->vmaddr += static_cast<uint64_t>(addressDelta);
            auto *section = reinterpret_cast<section_64 *>(segment + 1);
            for (uint32_t sectionIndex = 0; sectionIndex < segment->nsects;
                 ++sectionIndex) {
                section[sectionIndex].addr += static_cast<uint64_t>(addressDelta);
            }
        }
        commandOffset += command->cmdsize;
    }

    const uint64_t symbolBytes =
        static_cast<uint64_t>(symbolTable->nsyms) * sizeof(nlist_64);
    if (!rangeFits(symbolTable->symoff, symbolBytes, decoded.size())) {
        std::fprintf(stderr, "symbol table extends beyond decoded input\n");
        return 14;
    }
    auto *symbols = reinterpret_cast<nlist_64 *>(decoded.data() + symbolTable->symoff);
    for (uint32_t index = 0; index < symbolTable->nsyms; ++index) {
        if ((symbols[index].n_type & N_TYPE) == N_SECT) {
            symbols[index].n_value += static_cast<uint64_t>(addressDelta);
        }
    }

    std::vector<uint8_t> rebaseStream;
    rebaseStream.push_back(0x10 | REBASE_TYPE_POINTER);
    for (const RebaseLocation &rebase : rebases) {
        rebaseStream.push_back(0x20 | rebase.segmentIndex);
        appendUleb(rebaseStream, rebase.segmentOffset);
        rebaseStream.push_back(0x50 | 1);
    }
    rebaseStream.push_back(0x00);

    const uint64_t oldFileSize = decoded.size();
    decoded.insert(decoded.end(), rebaseStream.begin(), rebaseStream.end());
    header = reinterpret_cast<mach_header_64 *>(decoded.data());
    commandOffset = commandsStart;
    dyldInfo = nullptr;
    linkedit = nullptr;
    for (uint32_t index = 0; index < header->ncmds; ++index) {
        auto *command = reinterpret_cast<load_command *>(decoded.data() + commandOffset);
        if (command->cmd == LC_SEGMENT_64) {
            auto *segment = reinterpret_cast<segment_command_64 *>(command);
            if (std::strncmp(segment->segname, "__LINKEDIT", sizeof(segment->segname)) == 0) {
                linkedit = segment;
            }
        } else if (command->cmd == LC_DYLD_INFO ||
                   command->cmd == LC_DYLD_INFO_ONLY) {
            dyldInfo = reinterpret_cast<dyld_info_command *>(command);
        }
        commandOffset += command->cmdsize;
    }
    if (dyldInfo == nullptr || linkedit == nullptr || oldFileSize > UINT32_MAX ||
        rebaseStream.size() > UINT32_MAX) {
        std::fprintf(stderr, "cannot update reconstructed linkedit metadata\n");
        return 15;
    }
    dyldInfo->rebase_off = static_cast<uint32_t>(oldFileSize);
    dyldInfo->rebase_size = static_cast<uint32_t>(rebaseStream.size());
    linkedit->filesize += rebaseStream.size();
    const uint64_t requiredVmSize =
        (linkedit->filesize + kPageSize - 1) & ~(kPageSize - 1);
    linkedit->vmsize = std::max(linkedit->vmsize, requiredVmSize);

    if (!writeFile(argv[2], decoded)) {
        std::fprintf(stderr, "cannot write reconstructed Mach-O: %s\n",
                     std::strerror(errno));
        return 16;
    }

    std::printf("reconstructed %zu internal rebases; excluded %zu bind locations; "
                "uniform VM delta=%lld\n",
                rebases.size(), bindLocations.size(),
                static_cast<long long>(addressDelta));
    return 0;
}
