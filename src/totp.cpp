// totp.cpp - RFC 6238 TOTP / RFC 4226 HOTP with self-contained SHA-1/256/512
// (FIPS 180-4) and HMAC (RFC 2104).
#include "totp/totp.hpp"

#include <array>
#include <cstring>
#include <stdexcept>

namespace
{
  namespace ptotp
  {
    using Bytes = std::vector<std::uint8_t>;

    template <typename T>
    constexpr T rotl( T x, unsigned n ) { return static_cast<T>(( x << n ) | ( x >> ( sizeof( T ) * 8 - n ) )); }

    template <typename T>
    constexpr T rotr( T x, unsigned n ) { return static_cast<T>(( x >> n ) | ( x << ( sizeof( T ) * 8 - n ) )); }

    // Merkle-Damgard padding: 0x80, zeros, then big-endian bit length in a
    // field of lenBytes bytes, to a multiple of blockSize.
    Bytes pad( const Bytes& msg, std::size_t blockSize, std::size_t lenBytes )
    {
      Bytes m( msg );
      const std::uint64_t bitLen = static_cast<std::uint64_t>(msg.size()) * 8u;
      m.push_back( 0x80 );
      while ( ( m.size() + lenBytes ) % blockSize != 0 ) m.push_back( 0x00 );
      for ( std::size_t i = 0; i < lenBytes; ++i )
      {
        const std::size_t shift = ( lenBytes - 1 - i ) * 8;
        m.push_back( shift < 64 ? static_cast<std::uint8_t>(bitLen >> shift) : 0 );
      }
      return m;
    }

    template <typename W>
    W loadBE( const std::uint8_t* p )
    {
      W v = 0;
      for ( std::size_t i = 0; i < sizeof( W ); ++i ) v = static_cast<W>(( v << 8 ) | p[i]);
      return v;
    }

    template <typename W, std::size_t N>
    Bytes storeBE( const std::array<W, N>& h )
    {
      Bytes out;
      out.reserve( N * sizeof( W ) );
      for ( W w : h )
        for ( std::size_t i = sizeof( W ); i-- > 0; ) out.push_back( static_cast<std::uint8_t>(w >> ( i * 8 )) );
      return out;
    }

    // ---------------------------------------------------------------- SHA-1 ----
    Bytes sha1( const Bytes& msg )
    {
      std::array<std::uint32_t, 5> h{ 0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u };
      const Bytes m = pad( msg, 64, 8 );
      std::array<std::uint32_t, 80> w{};
      for ( std::size_t off = 0; off < m.size(); off += 64 )
      {
        for ( int t = 0; t < 16; ++t ) w[t] = loadBE<std::uint32_t>( &m[off + 4 * t] );
        for ( int t = 16; t < 80; ++t ) w[t] = rotl( w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16], 1 );
        std::uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
        for ( int t = 0; t < 80; ++t )
        {
          std::uint32_t f, k;
          if ( t < 20 )
          {
            f = ( b & c ) | ( ~b & d );
            k = 0x5A827999u;
          }
          else if ( t < 40 )
          {
            f = b ^ c ^ d;
            k = 0x6ED9EBA1u;
          }
          else if ( t < 60 )
          {
            f = ( b & c ) | ( b & d ) | ( c & d );
            k = 0x8F1BBCDCu;
          }
          else
          {
            f = b ^ c ^ d;
            k = 0xCA62C1D6u;
          }
          const std::uint32_t tmp = rotl( a, 5 ) + f + e + k + w[t];
          e = d;
          d = c;
          c = rotl( b, 30 );
          b = a;
          a = tmp;
        }
        h[0] += a;
        h[1] += b;
        h[2] += c;
        h[3] += d;
        h[4] += e;
      }
      return storeBE( h );
    }

    // -------------------------------------------------------------- SHA-256 ----
    Bytes sha256( const Bytes& msg )
    {
      static constexpr std::array<std::uint32_t, 64> K{
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
      };
      std::array<std::uint32_t, 8> h{
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
      };
      const Bytes m = pad( msg, 64, 8 );
      std::array<std::uint32_t, 64> w{};
      for ( std::size_t off = 0; off < m.size(); off += 64 )
      {
        for ( int t = 0; t < 16; ++t ) w[t] = loadBE<std::uint32_t>( &m[off + 4 * t] );
        for ( int t = 16; t < 64; ++t )
        {
          const std::uint32_t s0 = rotr( w[t - 15], 7 ) ^ rotr( w[t - 15], 18 ) ^ ( w[t - 15] >> 3 );
          const std::uint32_t s1 = rotr( w[t - 2], 17 ) ^ rotr( w[t - 2], 19 ) ^ ( w[t - 2] >> 10 );
          w[t] = w[t - 16] + s0 + w[t - 7] + s1;
        }
        auto [a, b, c, d, e, f, g, hh] = h;
        for ( int t = 0; t < 64; ++t )
        {
          const std::uint32_t S1 = rotr( e, 6 ) ^ rotr( e, 11 ) ^ rotr( e, 25 );
          const std::uint32_t ch = ( e & f ) ^ ( ~e & g );
          const std::uint32_t t1 = hh + S1 + ch + K[t] + w[t];
          const std::uint32_t S0 = rotr( a, 2 ) ^ rotr( a, 13 ) ^ rotr( a, 22 );
          const std::uint32_t maj = ( a & b ) ^ ( a & c ) ^ ( b & c );
          const std::uint32_t t2 = S0 + maj;
          hh = g;
          g = f;
          f = e;
          e = d + t1;
          d = c;
          c = b;
          b = a;
          a = t1 + t2;
        }
        h[0] += a;
        h[1] += b;
        h[2] += c;
        h[3] += d;
        h[4] += e;
        h[5] += f;
        h[6] += g;
        h[7] += hh;
      }
      return storeBE( h );
    }

    // -------------------------------------------------------------- SHA-512 ----
    Bytes sha512( const Bytes& msg )
    {
      static constexpr std::array<std::uint64_t, 80> K{
        0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
        0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
        0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
        0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
        0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
        0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
        0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
        0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
        0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
        0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
        0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
        0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
        0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
        0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
        0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
        0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
        0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
        0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
        0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
        0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817
      };
      std::array<std::uint64_t, 8> h{
        0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b,
        0xa54ff53a5f1d36f1, 0x510e527fade682d1, 0x9b05688c2b3e6c1f,
        0x1f83d9abfb41bd6b, 0x5be0cd19137e2179
      };
      const Bytes m = pad( msg, 128, 16 );
      std::array<std::uint64_t, 80> w{};
      for ( std::size_t off = 0; off < m.size(); off += 128 )
      {
        for ( int t = 0; t < 16; ++t ) w[t] = loadBE<std::uint64_t>( &m[off + 8 * t] );
        for ( int t = 16; t < 80; ++t )
        {
          const std::uint64_t s0 = rotr( w[t - 15], 1 ) ^ rotr( w[t - 15], 8 ) ^ ( w[t - 15] >> 7 );
          const std::uint64_t s1 = rotr( w[t - 2], 19 ) ^ rotr( w[t - 2], 61 ) ^ ( w[t - 2] >> 6 );
          w[t] = w[t - 16] + s0 + w[t - 7] + s1;
        }
        auto [a, b, c, d, e, f, g, hh] = h;
        for ( int t = 0; t < 80; ++t )
        {
          const std::uint64_t S1 = rotr( e, 14 ) ^ rotr( e, 18 ) ^ rotr( e, 41 );
          const std::uint64_t ch = ( e & f ) ^ ( ~e & g );
          const std::uint64_t t1 = hh + S1 + ch + K[t] + w[t];
          const std::uint64_t S0 = rotr( a, 28 ) ^ rotr( a, 34 ) ^ rotr( a, 39 );
          const std::uint64_t maj = ( a & b ) ^ ( a & c ) ^ ( b & c );
          const std::uint64_t t2 = S0 + maj;
          hh = g;
          g = f;
          f = e;
          e = d + t1;
          d = c;
          c = b;
          b = a;
          a = t1 + t2;
        }
        h[0] += a;
        h[1] += b;
        h[2] += c;
        h[3] += d;
        h[4] += e;
        h[5] += f;
        h[6] += g;
        h[7] += hh;
      }
      return storeBE( h );
    }

    // ----------------------------------------------------------------- HMAC ----
    Bytes hmac( totp::Algorithm alg, const Bytes& key, const Bytes& msg )
    {
      Bytes ( * hash )( const Bytes& ) = nullptr;
      std::size_t blockSize = 64;
      switch ( alg )
      {
        using enum totp::Algorithm;
      case SHA1: hash = sha1;
        blockSize = 64;
        break;
      case SHA256: hash = sha256;
        blockSize = 64;
        break;
      case SHA512: hash = sha512;
        blockSize = 128;
        break;
      }
      if ( !hash ) throw std::invalid_argument( "totp: unknown algorithm" );

      Bytes k = key.size() > blockSize ? hash( key ) : key;
      k.resize( blockSize, 0x00 );

      Bytes inner( blockSize ), outer( blockSize );
      for ( std::size_t i = 0; i < blockSize; ++i )
      {
        inner[i] = static_cast<std::uint8_t>(k[i] ^ 0x36);
        outer[i] = static_cast<std::uint8_t>(k[i] ^ 0x5c);
      }
      inner.insert( inner.end(), msg.begin(), msg.end() );
      const Bytes innerHash = hash( inner );
      outer.insert( outer.end(), innerHash.begin(), innerHash.end() );
      Bytes result = hash( outer );

      // Best-effort scrubbing of key-derived material.
      volatile std::uint8_t* p;
      for ( Bytes* v : { &k, &inner, &outer } )
      {
        p = v->data();
        for ( std::size_t i = 0; i < v->size(); ++i ) p[i] = 0;
      }
      return result;
    }

    constexpr std::uint64_t pow10( unsigned n )
    {
      std::uint64_t r = 1;
      while ( n-- ) r *= 10;
      return r;
    }
  } // namespace ptotp
} // namespace

namespace totp
{
  // ----------------------------------------------------------------- TOTP ----
  TOTP::TOTP( std::vector<std::uint8_t> secret, uint8_t digits, std::chrono::seconds timeStep,
    TimePoint t0, Algorithm alg )
    : secret_( std::move( secret ) ), timeStep_( timeStep ), t0_( t0 ), digits_( digits ), alg_( alg )
  {
    if ( secret_.empty() ) throw std::invalid_argument( "totp: secret must not be empty" );
    // Dynamic truncation yields a 31-bit value (max 2147483647), so >10 digits is meaningless.
    if ( digits_ < 1 || digits_ > 10 ) throw std::invalid_argument( "totp: digits must be in 1..10" );
    if ( timeStep_.count() <= 0 ) throw std::invalid_argument( "totp: time step must be positive" );
    if ( alg_ != Algorithm::SHA1 && alg_ != Algorithm::SHA256 && alg_ != Algorithm::SHA512 )
      throw std::invalid_argument( "totp: unknown algorithm" );
  }

  TOTP::TOTP( std::string_view secret, uint8_t digits, std::chrono::seconds timeStep,
    TimePoint t0, Algorithm alg )
    : TOTP( std::vector<std::uint8_t>( secret.begin(), secret.end() ), digits, timeStep, t0, alg )
  {
  }

  TOTP TOTP::fromBase32( std::string_view base32Secret, uint8_t digits,
    std::chrono::seconds timeStep, TimePoint t0, Algorithm alg )
  {
    return TOTP( decodeBase32( base32Secret ), digits, timeStep, t0, alg );
  }

  TOTP::~TOTP()
  {
    volatile std::uint8_t* p = secret_.data();
    for ( std::size_t i = 0; i < secret_.size(); ++i ) p[i] = 0;
  }

  std::uint64_t TOTP::timeStepCounter( TimePoint t ) const
  {
    if ( t < t0_ ) throw std::out_of_range( "totp: timestamp precedes T0" );
    const auto elapsedMs = static_cast<std::uint64_t>( ( t - t0_ ).count() );
    const auto stepMs = static_cast<std::uint64_t>(
      std::chrono::duration_cast<std::chrono::milliseconds>( timeStep_ ).count() );
    return elapsedMs / stepMs; // floor, since both are non-negative
  }

  std::string TOTP::hotp( std::uint64_t counter ) const
  {
    ptotp::Bytes msg( 8 );
    for ( int i = 7; i >= 0; --i )
    {
      msg[static_cast<std::size_t>(i)] = static_cast<std::uint8_t>( counter & 0xff );
      counter >>= 8;
    }
    const auto mac = ptotp::hmac( alg_, secret_, msg );

    // Dynamic truncation (RFC 4226 section 5.3).
    const std::size_t offset = mac.back() & 0x0f;
    const std::uint32_t binary = ( static_cast<std::uint32_t>( mac[offset] & 0x7f) << 24 ) |
        ( static_cast<std::uint32_t>( mac[offset + 1]) << 16 ) |
        ( static_cast<std::uint32_t>( mac[offset + 2]) << 8 ) |
        static_cast<std::uint32_t>( mac[offset + 3]);
    std::uint64_t value = binary % ptotp::pow10( digits_ );

    std::string out( digits_, '0' );
    for ( std::size_t i = digits_; i-- > 0 && value; )
    {
      out[i] = static_cast<char>( '0' + value % 10 );
      value /= 10;
    }
    return out;
  }

  std::string TOTP::generate( TimePoint t ) const { return hotp( timeStepCounter( t ) ); }

  bool TOTP::verify( std::string_view otp, TimePoint t, uint8_t window ) const
  {
    if ( otp.size() != digits_ || t < t0_ ) return false;
    for ( char ch : otp )
      if ( ch < '0' || ch > '9' ) return false;

    const std::uint64_t counter = timeStepCounter( t );
    const std::uint64_t lo = counter >= window ? counter - window : 0;
    const std::uint64_t hi = counter <= UINT64_MAX - window ? counter + window : UINT64_MAX;

    bool match = false;
    for ( std::uint64_t c = lo;; ++c )
    {
      const std::string expected = hotp( c );
      unsigned char diff = 0; // constant-time compare
      for ( std::size_t i = 0; i < digits_; ++i )
        diff |= static_cast<unsigned char>( expected[i] ^ otp[i] );
      match |= ( diff == 0 ); // keep scanning: do not leak which step matched
      if ( c == hi ) break;
    }
    return match;
  }

  std::vector<std::uint8_t> TOTP::decodeBase32( std::string_view in )
  {
    std::vector<std::uint8_t> out;
    std::uint32_t buffer = 0;
    int bits = 0;
    bool seenPad = false;
    for ( char ch : in )
    {
      if ( ch == ' ' || ch == '-' ) continue;
      if ( ch == '=' )
      {
        seenPad = true;
        continue;
      }
      if ( seenPad ) throw std::invalid_argument( "totp: base32 data after padding" );
      int v;
      if ( ch >= 'A' && ch <= 'Z' ) v = ch - 'A';
      else if ( ch >= 'a' && ch <= 'z' ) v = ch - 'a';
      else if ( ch >= '2' && ch <= '7' ) v = ch - '2' + 26;
      else throw std::invalid_argument( "totp: invalid base32 character" );
      buffer = ( buffer << 5 ) | static_cast<std::uint32_t>(v);
      bits += 5;
      if ( bits >= 8 )
      {
        bits -= 8;
        out.push_back( static_cast<std::uint8_t>( buffer >> bits ) );
        buffer &= ( 1u << bits ) - 1u;
      }
    }
    return out;
  }
} // namespace totp
