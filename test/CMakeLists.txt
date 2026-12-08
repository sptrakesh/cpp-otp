include_directories(../src)

set(Target_Name "cotp_test")
add_executable(${Target_Name} cotp_test.cpp)

add_executable(totp_test test_totp.cpp)

target_compile_definitions(${Target_Name}
  PRIVATE _FORTIFY_SOURCE=2
)

if (UNIX)
  if (APPLE)
    target_link_libraries(${Target_Name}
      PRIVATE cotp qrcodegen ${OPENSSL_LIBRARIES} ${JEMALLOC_LIBRARY}
    )
    target_link_libraries(totp_test
      PRIVATE cotp ${JEMALLOC_LIBRARY}
    )
  else()
    target_link_libraries(${Target_Name}
      PRIVATE cotp qrcodegen ${OPENSSL_LIBRARIES} jemalloc
    )
    target_link_libraries(totp_test
      PRIVATE cotp jemalloc
    )
  endif(APPLE)
else()
  target_link_libraries(${Target_Name}
    PRIVATE cotp qrcodegen ${OPENSSL_LIBRARIES}
  )
  target_link_libraries(${Target_Name}
    PRIVATE cotp
  )
endif(UNIX)

install(TARGETS ${Target_Name} totp_test DESTINATION bin)
