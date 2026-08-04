#pragma once

#include <cstdlib>
#include <string_view>

#include "libOTe/TwoChooseOne/ConfigureCode.h"
#include "yacl/base/exception.h"

namespace examples::onemalpsu {

// Compression code for Silent OT instances owned by this example. The
// SecureJoin APRR24 dependency manages its internal correlations separately.
inline osuCrypto::MultType SilentCompressionCode() {
  static const osuCrypto::MultType code = [] {
    const char* value = std::getenv("ONEMALPSU_SILENT_CODE");
    if (value == nullptr || std::string_view(value).empty() ||
        std::string_view(value) == "tungsten") {
      return osuCrypto::MultType::Tungsten;
    }
    if (std::string_view(value) == "exacc7" ||
        std::string_view(value) == "ecc7") {
      return osuCrypto::MultType::ExAcc7;
    }
    if (std::string_view(value) == "exconv7x24") {
      return osuCrypto::MultType::ExConv7x24;
    }
    if (std::string_view(value) == "default" ||
        std::string_view(value) == "blkacc3x32") {
      return osuCrypto::MultType::BlkAcc3x32;
    }
    YACL_THROW("unsupported ONEMALPSU_SILENT_CODE={}, expected tungsten, "
               "exacc7/ecc7, exconv7x24, or default",
               value);
  }();
  return code;
}

inline const char* SilentCompressionCodeName() {
  switch (SilentCompressionCode()) {
    case osuCrypto::MultType::Tungsten:
      return "tungsten";
    case osuCrypto::MultType::ExAcc7:
      return "exacc7";
    case osuCrypto::MultType::ExConv7x24:
      return "exconv7x24";
    case osuCrypto::MultType::BlkAcc3x32:
      return "blkacc3x32";
    default:
      return "other";
  }
}

}  // namespace examples::onemalpsu
