find_path(PCAP_INCLUDE_DIR pcap/pcap.h)
find_library(PCAP_LIBRARY pcap)
if(NOT PCAP_INCLUDE_DIR OR NOT PCAP_LIBRARY)
  message(FATAL_ERROR "Discovery requires libpcap development headers and library")
endif()

# Keep capture and protocol decoding out of the gateway and its plugins.
add_library(neuron-discovery-core STATIC capture.c engine.c inventory.c read_log.c register_store.c
  protocol/registry.c protocol/modbus_tcp.c)
target_include_directories(neuron-discovery-core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR} ${PCAP_INCLUDE_DIR})
target_link_libraries(neuron-discovery-core PUBLIC ${PCAP_LIBRARY} jansson)

add_executable(neuron-discovery-replay replay.c)
target_link_libraries(neuron-discovery-replay PRIVATE neuron-discovery-core)
set_target_properties(neuron-discovery-replay PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR})
install(TARGETS neuron-discovery-replay RUNTIME DESTINATION bin)

if(NOT DISABLE_UT)
  find_package(Python3 COMPONENTS Interpreter REQUIRED)
  add_test(NAME discovery_replay
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/fixtures/discovery/test_replay.py
            $<TARGET_FILE:neuron-discovery-replay>)
endif()

if(ENABLE_DEVICE_DISCOVERY)
  if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
    message(FATAL_ERROR "Device discovery requires Linux")
  endif()
  add_executable(neuron-discovery-worker worker.c preview.c register_io.c)
  target_link_libraries(neuron-discovery-worker PRIVATE neuron-discovery-core)
  set_target_properties(neuron-discovery-worker PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR})
  install(TARGETS neuron-discovery-worker RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})

  target_compile_definitions(neuron PRIVATE NEU_ENABLE_DEVICE_DISCOVERY)
  target_compile_definitions(neuron-base PRIVATE NEU_ENABLE_DEVICE_DISCOVERY)
  target_sources(neuron PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/session.c
    ${CMAKE_CURRENT_SOURCE_DIR}/interfaces.c ${CMAKE_CURRENT_SOURCE_DIR}/modbus_routes.c
    ${CMAKE_CURRENT_SOURCE_DIR}/register_io.c ${CMAKE_CURRENT_SOURCE_DIR}/register_query.c
    ${CMAKE_CURRENT_SOURCE_DIR}/history.c ${CMAKE_CURRENT_SOURCE_DIR}/match.c
    ${CMAKE_CURRENT_SOURCE_DIR}/storage.c
    ${CMAKE_CURRENT_SOURCE_DIR}/upload.c ${CMAKE_SOURCE_DIR}/plugins/restful/discovery_chunk.c
    ${CMAKE_CURRENT_SOURCE_DIR}/result_io.c ${CMAKE_SOURCE_DIR}/plugins/restful/discovery_handle.c)
  add_dependencies(neuron neuron-discovery-worker)
  if(NOT DISABLE_UT)
    # Instrument a separate copy for the pressure fixture only. Resolve relative
    # source paths in the original target's directory, without altering it.
    get_target_property(meter_root plugin-modbus-tcp SOURCE_DIR)
    get_target_property(meter_sources plugin-modbus-tcp SOURCES)
    add_library(discovery-poll-meter SHARED EXCLUDE_FROM_ALL
      ${CMAKE_SOURCE_DIR}/tests/fixtures/discovery/poll_meter.c)
    foreach(source IN LISTS meter_sources)
      get_filename_component(meter_source "${source}" ABSOLUTE BASE_DIR "${meter_root}")
      target_sources(discovery-poll-meter PRIVATE "${meter_source}")
    endforeach()
    target_include_directories(discovery-poll-meter PRIVATE
      ${CMAKE_SOURCE_DIR}/include/neuron "${meter_root}")
    target_link_libraries(discovery-poll-meter PRIVATE neuron-base "-Wl,--wrap=modbus_group_timer")
    set_target_properties(discovery-poll-meter PROPERTIES
      LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/tests/discovery)

    add_executable(discovery-interfaces-test
      ${CMAKE_SOURCE_DIR}/tests/fixtures/discovery/test_interfaces.c interfaces.c)
    target_include_directories(discovery-interfaces-test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
    target_link_libraries(discovery-interfaces-test PRIVATE jansson)
    add_test(NAME discovery_interfaces COMMAND $<TARGET_FILE:discovery-interfaces-test>)
    add_executable(discovery-modbus-routes-test
      ${CMAKE_SOURCE_DIR}/tests/fixtures/discovery/test_modbus_routes.c modbus_routes.c)
    target_include_directories(discovery-modbus-routes-test PRIVATE
      ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_SOURCE_DIR}/include/neuron ${CMAKE_SOURCE_DIR}/src)
    target_link_libraries(discovery-modbus-routes-test PRIVATE jansson sqlite3)
    add_test(NAME discovery_modbus_routes COMMAND $<TARGET_FILE:discovery-modbus-routes-test>)
    add_dependencies(neuron-discovery-worker neuron-discovery-replay)
    add_test(NAME discovery_inventory
      COMMAND ${Python3_EXECUTABLE} -B ${CMAKE_SOURCE_DIR}/tests/fixtures/discovery/test_inventory.py
              $<TARGET_FILE:neuron-discovery-worker>)
    add_executable(discovery-adapter-test ${CMAKE_SOURCE_DIR}/tests/fixtures/discovery/test_adapter.c)
    target_link_libraries(discovery-adapter-test PRIVATE neuron-discovery-core
      "-Wl,--wrap=pcap_next_ex" "-Wl,--wrap=pcap_stats" "-Wl,--wrap=clock_gettime")
    add_test(NAME discovery_adapter
      COMMAND ${Python3_EXECUTABLE} -B ${CMAKE_SOURCE_DIR}/tests/fixtures/discovery/test_adapter.py
              $<TARGET_FILE:discovery-adapter-test>)
    add_executable(discovery-snapshot-test
      ${CMAKE_SOURCE_DIR}/tests/fixtures/discovery/test_snapshot.c result_io.c preview.c register_io.c)
    target_include_directories(discovery-snapshot-test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
    target_link_libraries(discovery-snapshot-test PRIVATE jansson)
    add_test(NAME discovery_snapshot COMMAND $<TARGET_FILE:discovery-snapshot-test>)
    add_executable(discovery-register-test
      ${CMAKE_SOURCE_DIR}/tests/fixtures/discovery/test_registers.c
      session.c upload.c result_io.c register_io.c register_query.c history.c match.c storage.c)
    target_include_directories(discovery-register-test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
    target_link_libraries(discovery-register-test PRIVATE jansson OpenSSL::Crypto Threads::Threads m)
    set_target_properties(discovery-register-test PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR})
    add_dependencies(discovery-register-test neuron-discovery-worker)
    add_test(NAME discovery_registers
      COMMAND ${Python3_EXECUTABLE} -B ${CMAKE_SOURCE_DIR}/tests/fixtures/discovery/test_registers.py
              $<TARGET_FILE:discovery-register-test>)
    add_test(NAME discovery_storage
      COMMAND ${Python3_EXECUTABLE} -B ${CMAKE_SOURCE_DIR}/tests/fixtures/discovery/test_storage.py
              $<TARGET_FILE:discovery-register-test>)
    add_executable(discovery-upload-test
      ${CMAKE_SOURCE_DIR}/tests/fixtures/discovery/test_upload.c session.c upload.c result_io.c register_io.c register_query.c
      history.c match.c storage.c ${CMAKE_SOURCE_DIR}/plugins/restful/discovery_chunk.c)
    target_include_directories(discovery-upload-test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
      ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/plugins/restful)
    target_compile_definitions(discovery-upload-test PRIVATE DISCOVERY_UPLOAD_IDLE_MS=250)
    target_link_libraries(discovery-upload-test PRIVATE jansson OpenSSL::Crypto Threads::Threads m
      "-Wl,--wrap=fstatfs" "-Wl,--wrap=pwrite" "-Wl,--wrap=pread")
    add_test(NAME discovery_upload COMMAND $<TARGET_FILE:discovery-upload-test>)
    set_tests_properties(discovery_upload PROPERTIES TIMEOUT 15)
  endif()
endif()
