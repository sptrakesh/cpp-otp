// Tests against the official vectors in RFC 6238 Appendix B and RFC 4226 Appendix D.
#include "totp/totp.hpp"

#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>

using namespace std::chrono;
using totp::Algorithm;
using totp::TimePoint;
using totp::TOTP;

static int failures = 0, checks = 0;
#define CHECK(cond)                                                              \
    do {                                                                         \
        ++checks;                                                                \
        if (!(cond)) {                                                           \
            ++failures;                                                          \
            std::cerr << __FILE__ << ":" << __LINE__ << ": FAILED: " #cond "\n"; \
        }                                                                        \
    } while (0)

template <typename F>
static bool throws( F f )
{
  try { f(); } catch ( const std::exception& ) { return true; }
  return false;
}

static TimePoint at( std::int64_t unixSeconds ) { return TimePoint{ seconds{ unixSeconds } }; }

int main()
{
  const std::string seed20 = "12345678901234567890";
  const std::string seed32 = "12345678901234567890123456789012";
  const std::string seed64 = "1234567890123456789012345678901234567890123456789012345678901234";

  TOTP sha1( seed20, 8, seconds{ 30 }, TimePoint{}, Algorithm::SHA1 );
  TOTP sha256( seed32, 8, seconds{ 30 }, TimePoint{}, Algorithm::SHA256 );
  TOTP sha512( seed64, 8, seconds{ 30 }, TimePoint{}, Algorithm::SHA512 );

  // RFC 6238 Appendix B.
  struct Vec
  {
    std::int64_t t;
    std::uint64_t T;
    const char* s1,* s256,* s512;
  };
  const Vec vectors[] = {
    { 59, 0x0000000000000001, "94287082", "46119246", "90693936" },
    { 1111111109, 0x00000000023523EC, "07081804", "68084774", "25091201" },
    { 1111111111, 0x00000000023523ED, "14050471", "67062674", "99943326" },
    { 1234567890, 0x000000000273EF07, "89005924", "91819424", "93441116" },
    { 2000000000, 0x0000000003F940AA, "69279037", "90698825", "38618901" },
    { 20000000000, 0x0000000027BC86AA, "65353130", "77737706", "47863826" },
  };
  for ( const auto& v : vectors )
  {
    CHECK( sha1.timeStepCounter(at(v.t)) == v.T );
    CHECK( sha1.generate(at(v.t)) == v.s1 );
    CHECK( sha256.generate(at(v.t)) == v.s256 );
    CHECK( sha512.generate(at(v.t)) == v.s512 );
    CHECK( sha1.verify(v.s1, at(v.t)) );
    CHECK( sha256.verify(v.s256, at(v.t)) );
    CHECK( sha512.verify(v.s512, at(v.t)) );
  }

  // RFC 4226 Appendix D (HOTP, counters 0..9), via a 1-second step so T == t.
  const char* hotpVec[] = {
    "755224", "287082", "359152", "969429", "338314",
    "254676", "287922", "162583", "399871", "520489"
  };
  TOTP hotpish( seed20, 6, seconds{ 1 } );
  for ( int c = 0; c < 10; ++c )
    CHECK( hotpish.generate(at(c)) == hotpVec[c] );

  // Millisecond precision: same step until the boundary is crossed.
  CHECK( sha1.generate(TimePoint{milliseconds{59'999}}) == "94287082" );
  CHECK( sha1.generate(TimePoint{milliseconds{60'000}}) != "94287082" );
  CHECK( sha1.timeStepCounter(TimePoint{milliseconds{29'999}}) == 0 );
  CHECK( sha1.timeStepCounter(TimePoint{milliseconds{30'000}}) == 1 );

  // Verification window.
  const TimePoint t = at( 1111111111 );
  const std::string prev = sha1.generate( t - seconds{ 30 } );
  const std::string next = sha1.generate( t + seconds{ 30 } );
  const std::string far = sha1.generate( t + seconds{ 90 } );
  CHECK( !sha1.verify(prev, t) );
  CHECK( sha1.verify(prev, t, 1) );
  CHECK( sha1.verify(next, t, 1) );
  CHECK( !sha1.verify(far, t, 1) );
  CHECK( sha1.verify(far, t, 3) );
  CHECK( sha1.verify(sha1.generate(at(10)), at(10), 5) ); // window clamps at counter 0

  // Malformed input is rejected, not thrown.
  CHECK( !sha1.verify("1405047", t) ); // too short
  CHECK( !sha1.verify("140504711", t) ); // too long
  CHECK( !sha1.verify("1405047a", t) ); // non-digit
  CHECK( !sha1.verify("", t) );
  CHECK( !sha1.verify("14050472", t) ); // wrong code

  // Default parameters: 6 digits, 30 s, SHA-1 -> last 6 digits of the 8-digit value.
  TOTP def( seed20 );
  CHECK( def.generate(at(59)) == "287082" );
  CHECK( def.generate(at(1111111109)) == "081804" ); // leading zero preserved
  CHECK( def.digits() == 6 && def.timeStep() == seconds{30} && def.algorithm() == Algorithm::SHA1 );

  // Non-zero T0.
  TOTP shifted( seed20, 8, seconds{ 30 }, at( 1000 ) );
  CHECK( shifted.generate(at(1059)) == "94287082" );
  CHECK( throws([&] { [[maybe_unused]] const auto value = shifted.generate(at(999)); }) );
  CHECK( !shifted.verify("94287082", at(999)) );

  // Base32 secret (RFC 4648): "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" == "12345678901234567890".
  CHECK( TOTP::decodeBase32("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ") ==
    std::vector<std::uint8_t>(seed20.begin(), seed20.end()) );
  CHECK( TOTP::decodeBase32("MZXW6YQ=") == std::vector<std::uint8_t>({'f', 'o', 'o', 'b'}) );
  TOTP b32 = TOTP::fromBase32( "gezd gnbv gy3t qojq gezd gnbv gy3t qojq", 8 );
  CHECK( b32.generate(at(59)) == "94287082" );
  CHECK( throws([] { TOTP::decodeBase32("ABC1"); }) );

  // Key longer than the hash block size gets hashed first (HMAC path coverage).
  TOTP longKey( std::string( 200, 'k' ), 6, seconds{ 30 }, TimePoint{}, Algorithm::SHA256 );
  CHECK( longKey.generate(at(59)).size() == 6 );
  CHECK( longKey.verify(longKey.generate(at(59)), at(59)) );

  // Copies behave identically.
  TOTP copy = sha256;
  CHECK( copy.generate(at(59)) == "46119246" );

  // Parameter validation.
  CHECK( throws([] { TOTP(std::string{}); }) );
  CHECK( throws([&] { TOTP(seed20, 0); }) );
  CHECK( throws([&] { TOTP(seed20, 11); }) );
  CHECK( throws([&] { TOTP(seed20, 6, seconds{0}); }) );
  CHECK( TOTP(seed20, 10).generate(at(59)).size() == 10 );

  // Works with a real clock value too.
  const auto now = time_point_cast<milliseconds>( system_clock::now() );
  CHECK( def.verify(def.generate(now), now) );

  std::cout << ( checks - failures ) << "/" << checks << " checks passed\n";
  return failures == 0 ? 0 : 1;
}
