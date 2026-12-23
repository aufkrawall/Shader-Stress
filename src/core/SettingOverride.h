// SettingOverride.h - Temporary values for small text settings (Linux sysfs):
// remembers what was there before the first change and puts it back.
#pragma once
#include <cstdio>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

class SettingOverride {
public:
  // Writes `value` to `path`. False when it cannot be read or written (no
  // rights, no such setting); nothing is remembered then.
  bool Set(const std::string &path, const std::string &value) {
    std::lock_guard<std::mutex> lk(mtx_);
    std::string old;
    if (!Read(path, old)) return false;
    if (old == value) return true;
    if (!Write(path, value)) return false;
    for (const auto &s : saved_)
      if (s.first == path) return true; // changed before: the first value counts
    saved_.emplace_back(path, old);
    return true;
  }
  // Last change first: one setting can depend on another. Returns their number.
  size_t Restore() {
    std::lock_guard<std::mutex> lk(mtx_);
    size_t n = 0;
    for (size_t i = saved_.size(); i-- > 0;) n += Write(saved_[i].first, saved_[i].second);
    saved_.clear();
    return n;
  }

private:
  static bool Read(const std::string &path, std::string &out) {
    FILE *f = fopen(path.c_str(), "r");
    if (!f) return false;
    char line[128] = {};
    const bool ok = fgets(line, sizeof(line), f) != nullptr;
    fclose(f);
    out = line;
    while (!out.empty() && (out.back() == '\n' || out.back() == '\r' || out.back() == ' ')) out.pop_back();
    return ok && !out.empty();
  }
  static bool Write(const std::string &path, const std::string &value) {
    FILE *f = fopen(path.c_str(), "w");
    if (!f) return false;
    const bool written = fputs(value.c_str(), f) >= 0;
    return fclose(f) == 0 && written; // sysfs reports a rejected value here
  }
  std::mutex mtx_;
  std::vector<std::pair<std::string, std::string>> saved_;
};
