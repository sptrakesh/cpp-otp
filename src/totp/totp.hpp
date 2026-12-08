// totp.hpp - Pure C++17 implementation of RFC 6238 (TOTP) on top of RFC 4226 (HOTP).
//
// No third-party dependencies: SHA-1, SHA-256, SHA-512 and HMAC are implemented
// internally (see src/totp.cpp).
#pragma once

#include <chrono>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace totp
{
  /// Timestamp type used throughout the API (millisecond precision, Unix epoch).
  using TimePoint = std::chrono::time_point<std::chrono::system_clock, std::chrono::milliseconds>;

  /// HMAC hash function, as allowed by RFC 6238 section 1.2.
  enum class Algorithm : uint_fast8_t { SHA1, SHA256, SHA512 };

  class TOTP
  {
  public:
    /// @param secret   Shared secret K as raw bytes.
    /// @param digits   Number of OTP digits (1..10; RFC 6238 examples use 6 or 8).
    /// @param timeStep Time step X (default 30 s; must be > 0).
    /// @param t0       Unix time to start counting time steps, T0 (default: epoch).
    /// @param alg      HMAC hash function (default SHA-1).
    /// @throws std::invalid_argument on empty secret or invalid parameters.
    explicit TOTP( std::vector<std::uint8_t> secret,
      uint8_t digits = 6,
      std::chrono::seconds timeStep = std::chrono::seconds{ 30 },
      TimePoint t0 = TimePoint{},
      Algorithm alg = Algorithm::SHA1 );

    /// Convenience overload: the bytes of @p secret are used as-is (not decoded).
    explicit TOTP( std::string_view secret,
      uint8_t digits = 6,
      std::chrono::seconds timeStep = std::chrono::seconds{ 30 },
      TimePoint t0 = TimePoint{},
      Algorithm alg = Algorithm::SHA1 );

    /// Build from a Base32 (RFC 4648) secret, as used by authenticator apps.
    /// Case-insensitive; spaces, hyphens and '=' padding are ignored.
    static TOTP fromBase32( std::string_view base32Secret,
      uint8_t digits = 6,
      std::chrono::seconds timeStep = std::chrono::seconds{ 30 },
      TimePoint t0 = TimePoint{},
      Algorithm alg = Algorithm::SHA1 );

    ~TOTP();

    TOTP( const TOTP& ) = default;

    TOTP( TOTP&& ) noexcept = default;

    TOTP& operator=( const TOTP& ) = default;

    TOTP& operator=( TOTP&& ) noexcept = default;

    /// Generate the OTP for timestamp @p t, zero-padded to digits() characters.
    /// @throws std::out_of_range if @p t is earlier than T0.
    [[nodiscard]] std::string generate( TimePoint t ) const;

    /// Verify @p otp at timestamp @p t.
    /// @param window Number of adjacent time steps accepted on each side to allow
    ///               for clock drift / network delay (RFC 6238 section 5.2).
    ///               0 = exact time step only.
    /// Comparison is constant-time. Returns false (never throws) for malformed
    /// input or a timestamp earlier than T0.
    [[nodiscard]] bool verify( std::string_view otp, TimePoint t, uint8_t window = 0 ) const;

    /// Verify @p otp at current timestamp.
    /// @param window Number of adjacent time steps accepted on each side to allow
    ///               for clock drift / network delay (RFC 6238 section 5.2).
    ///               0 = exact time step only.
    /// Comparison is constant-time. Returns false (never throws) for malformed
    /// input or a timestamp earlier than T0.
    [[nodiscard]] bool verify( std::string_view otp, uint8_t window = 0 ) const
    {
      return verify( otp, TimePoint{ std::chrono::duration_cast<std::chrono::milliseconds>( std::chrono::system_clock::now().time_since_epoch() ) }, window );
    }

    /// The time-step counter T = floor((t - T0) / X) for timestamp @p t.
    /// @throws std::out_of_range if @p t is earlier than T0.
    [[nodiscard]] std::uint64_t timeStepCounter( TimePoint t ) const;

    [[nodiscard]] uint8_t digits() const noexcept { return digits_; }
    [[nodiscard]] std::chrono::seconds timeStep() const noexcept { return timeStep_; }
    [[nodiscard]] TimePoint t0() const noexcept { return t0_; }
    [[nodiscard]] Algorithm algorithm() const noexcept { return alg_; }

    /// Decode an RFC 4648 Base32 string. @throws std::invalid_argument.
    static std::vector<std::uint8_t> decodeBase32( std::string_view in );

  private:
    [[nodiscard]] std::string hotp( std::uint64_t counter ) const; // RFC 4226

    std::vector<std::uint8_t> secret_;
    std::chrono::seconds timeStep_;
    TimePoint t0_;
    uint8_t digits_;
    Algorithm alg_;
  };
} // namespace totp
