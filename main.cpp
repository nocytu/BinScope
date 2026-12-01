#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

using U = std::uint64_t;
struct File {
  std::vector<unsigned char> data;
  bool little = true;
  void check(U offset, U count) const {
    if (offset > data.size() || count > data.size() - offset)
      throw std::runtime_error("field outside file");
  }
  U number(U p, unsigned width) const {
    check(p, width);
    U value = 0;
    for (unsigned i = 0; i < width; ++i)
      value = (value << 8) | data[p + (little ? width - 1 - i : i)];
    return value;
  }
  std::string name(U p, U size) const {
    check(p, size);
    std::string result;
    for (U i = 0; i < std::min<U>(size, 128) && data[p + i]; ++i) {
      unsigned char c = data[p + i];
      result += c >= 32 && c <= 126 ? char(c) : '?';
    }
    return result;
  }
};
struct Section {
  std::string name;
  U offset, size;
};
struct Image {
  std::string format;
  U machine, entry;
  std::vector<Section> sections;
};
Image pe(const File &f) {
  U p = f.number(60, 4);
  if (f.number(p, 4) != 0x4550)
    throw std::runtime_error("invalid PE signature");
  U count = f.number(p + 6, 2), optSize = f.number(p + 20, 2), opt = p + 24;
  if (optSize < 20)
    throw std::runtime_error("short optional header");
  U magic = f.number(opt, 2);
  if (magic != 0x10b && magic != 0x20b)
    throw std::runtime_error("unknown PE optional header");
  Image image{magic == 0x20b ? "PE32+" : "PE32",
              f.number(p + 4, 2),
              f.number(opt + 16, 4),
              {}};
  U table = opt + optSize;
  f.check(table, count * 40);
  for (U i = 0; i < count; ++i) {
    U h = table + i * 40;
    image.sections.push_back(
        {f.name(h, 8), f.number(h + 20, 4), f.number(h + 16, 4)});
  }
  return image;
}
Image elf(File &f) {
  U cls = f.number(4, 1), order = f.number(5, 1);
  if ((cls != 1 && cls != 2) || (order != 1 && order != 2))
    throw std::runtime_error("invalid ELF ident");
  f.little = order == 1;
  bool wide = cls == 2;
  unsigned w = wide ? 8 : 4;
  U table = f.number(wide ? 40 : 32, w), step = f.number(wide ? 58 : 46, 2);
  U count = f.number(wide ? 60 : 48, 2), names = f.number(wide ? 62 : 50, 2);
  Image image{wide ? "ELF64" : "ELF32", f.number(18, 2), f.number(24, w), {}};
  if (!table && !count)
    return image;
  if (!table || step < (wide ? 64u : 40u))
    throw std::runtime_error("invalid section table");
  f.check(table, step);
  if (!count)
    count = f.number(table + (wide ? 32 : 20), w);
  if (names == 65535)
    names = f.number(table + (wide ? 40 : 24), 4);
  if (count > (f.data.size() - table) / step || names >= count)
    throw std::runtime_error("invalid section count");
  U namesHeader = table + names * step, base = 0, length = 0;
  if (names) {
    base = f.number(namesHeader + (wide ? 24 : 16), w);
    length = f.number(namesHeader + (wide ? 32 : 20), w);
    f.check(base, length);
  }
  for (U i = 1; i < count; ++i) {
    U h = table + i * step, key = f.number(h, 4), type = f.number(h + 4, 4);
    image.sections.push_back(
        {key < length ? f.name(base + key, length - key)
                      : "#" + std::to_string(i),
         f.number(h + (wide ? 24 : 16), w),
         type == 8 ? 0 : f.number(h + (wide ? 32 : 20), w)});
  }
  return image;
}
int main(int argc, char **argv) try {
  if (argc != 3 || std::string(argv[1]) != "inspect") {
    std::cerr << "usage: binscope inspect FILE\n";
    return 2;
  }
  std::ifstream input(argv[2], std::ios::binary | std::ios::ate);
  auto size = input.tellg();
  if (size < 0 || size > 256 * 1024 * 1024)
    throw std::runtime_error("cannot open file or file exceeds 256 MiB");
  File file;
  file.data.resize(static_cast<size_t>(size));
  input.seekg(0);
  if (!input.read(reinterpret_cast<char *>(file.data.data()), size))
    throw std::runtime_error("read failed");
  Image image;
  if (file.number(0, 2) == 0x5a4d)
    image = pe(file);
  else if (file.number(0, 4) == 0x464c457f)
    image = elf(file);
  else
    throw std::runtime_error("expected PE or ELF");
  std::cout << image.format << "  machine=0x" << std::hex << image.machine
            << "  entry=0x" << image.entry << "\n";
  std::cout << "offset\tsize\tbits/byte\tsection\n";
  U total = 0;
  for (const auto &s : image.sections) {
    if (s.size)
      file.check(s.offset, s.size);
    total += s.size;
    if (total > 2 * file.data.size())
      throw std::runtime_error("excessive section overlap");
    std::array<U, 256> counts{};
    for (U i = 0; i < s.size; ++i)
      ++counts[file.data[s.offset + i]];
    double entropy = 0;
    for (auto n : counts)
      if (n) {
        double p = double(n) / s.size;
        entropy -= p * std::log2(p);
      }
    std::cout << "0x" << std::hex << s.offset << "\t" << std::dec << s.size
              << "\t" << std::fixed << std::setprecision(2) << entropy << "\t"
              << s.name;
    if (s.name.rfind("UPX", 0) == 0)
      std::cout << "  [UPX name]";
    if (s.name.rfind(".vmp", 0) == 0)
      std::cout << "  [VMProtect name]";
    std::cout << "\n";
  }
  return 0;
} catch (const std::exception &e) {
  std::cerr << "binscope: " << e.what() << "\n";
  return 1;
}
