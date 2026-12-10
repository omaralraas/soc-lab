# Zeek site policy for the lab (used by `lab network`).
# Zeek runs twice on data/out/network/lab.pcap: TSV logs for RITA, JSON logs for Splunk/KQL.

@load base/frameworks/notice
@load base/frameworks/sumstats
@load frameworks/files/hash-all-files      # md5/sha1/sha256 of every file seen on the wire
@load policy/protocols/http/header-names   # adds client_header_names to http.log
@load policy/protocols/conn/mac-logging

# Only the company LAN is "local". Zeek also treats reserved ranges as local by default,
# which would include the lab's attacker infrastructure (RFC 5737 documentation ranges).
redef Site::private_address_space_is_local = F;
redef Site::local_nets = { 10.0.0.0/8 };

# hash-all-files does MD5+SHA1; add SHA256 so file hashes match threat intel / EDR telemetry
event file_new(f: fa_file)
    {
    Files::add_analyzer(f, Files::ANALYZER_SHA256);
    }

# Lab detections (detections/zeek/*.zeek)
@load /det/dns-tunnel.zeek
@load /det/http-download-no-ua.zeek
