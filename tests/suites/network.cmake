foreach(driver IN ITEMS proxy_settings autoproxy host_proxy)
    nt_scenario(extra.windows-proxy.${driver} LABELS network windows-proxy INPUTS ntemu ntpac guest_${driver}
        COMMAND "${Python3_EXECUTABLE}" tests/${driver}.py)
endforeach()
foreach(driver IN ITEMS windows_http http_policy)
    nt_scenario(extra.windows-http.${driver} LABELS network windows-http INPUTS ntemu guest_winhttp guest_wininet
        COMMAND "${Python3_EXECUTABLE}" tests/${driver}.py)
    nt_scenario(extra.windows-https.${driver} LABELS network windows-https INPUTS ntemu guest_winhttp guest_wininet
        COMMAND "${Python3_EXECUTABLE}" tests/${driver}.py --https)
endforeach()
nt_scenario(extra.windows-http2.alpn LABELS network windows-http2 INPUTS ntemu guest_alpn
    COMMAND "${Python3_EXECUTABLE}" tests/run_case.py alpn)
nt_scenario(extra.windows-http2.windows_http2 LABELS network windows-http2 INPUTS ntemu guest_winhttp guest_wininet
    COMMAND "${Python3_EXECUTABLE}" tests/windows_http2.py)
set_tests_properties(extra.windows-http2.windows_http2 PROPERTIES DEPENDS extra.windows-http2.alpn)
nt_scenario(extra.windows-websocket LABELS network windows-websocket INPUTS ntemu guest_websocket
    COMMAND "${Python3_EXECUTABLE}" tests/windows_websocket.py)
nt_scenario(extra.proxy-isolation LABELS network proxy-isolation INPUTS ntemu guest_proxy_isolation
    COMMAND "${Python3_EXECUTABLE}" tests/proxy_isolation.py)
nt_scenario(extra.pac-scm LABELS network pac-scm INPUTS ntemu guest_autoproxy guest_scm_observe ntpac
    COMMAND "${Python3_EXECUTABLE}" tests/pac_scm.py)
nt_scenario(extra.schannel LABELS network schannel INPUTS ntemu guest_schannel TIMEOUT 40
    COMMAND sh tests/schannel.sh "$<TARGET_FILE:ntemu>" "${fixtures}/schannel.exe")
nt_scenario(extra.windows-https.curl LABELS network windows-https schannel INPUTS ntemu
    COMMAND "${Python3_EXECUTABLE}" tests/python_https.py --curl-only)
nt_scenario(extra.nsi-changes LABELS network INPUTS ntemu guest_adapters TIMEOUT 30
    COMMAND "${Python3_EXECUTABLE}" tests/nsi_changes.py)
nt_scenario(extra.dns-client LABELS network dns-client INPUTS ntemu guest_dns_client TIMEOUT 120
    COMMAND "${Python3_EXECUTABLE}" tests/dns_client.py)
set_tests_properties(extra.dns-client PROPERTIES SKIP_RETURN_CODE 77)
set_tests_properties(extra.nsi-changes PROPERTIES SKIP_RETURN_CODE 77)
