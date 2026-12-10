##! Detect DNS tunnelling: many queries with very long first labels to one base domain.
##!
##! Raises DNSTunnel::Long_Label_Burst in notice.log.
##! MITRE ATT&CK: T1048.003 (exfiltration over unencrypted non-C2 protocol), T1071.004 (DNS).

@load base/frameworks/notice
@load base/frameworks/sumstats

module DNSTunnel;

export {
    redef enum Notice::Type += { Long_Label_Burst };

    ## A first label at least this long is "suspicious".
    const min_label_len = 40 &redef;
    ## How many suspicious queries to one base domain from one host before we raise a notice.
    const query_threshold = 50.0 &redef;
    ## Sliding window for counting.
    const window = 10 min &redef;
}

event zeek_init()
    {
    local r = SumStats::Reducer($stream="dnstunnel.long", $apply=set(SumStats::SUM));
    SumStats::create([$name="dns-tunnel",
                      $epoch=window,
                      $reducers=set(r),
                      $threshold=query_threshold,
                      $threshold_val(key: SumStats::Key, result: SumStats::Result) =
                          { return result["dnstunnel.long"]$sum; },
                      $threshold_crossed(key: SumStats::Key, result: SumStats::Result) =
                          {
                          NOTICE([$note=Long_Label_Burst,
                                  $src=key$host,
                                  $sub=key$str,
                                  $msg=fmt("%s sent %.0f+ DNS queries with labels >= %d chars for *.%s within %s",
                                           key$host, result["dnstunnel.long"]$sum, min_label_len, key$str, window),
                                  $identifier=cat(key$host, key$str)]);
                          }]);
    }

event dns_request(c: connection, msg: dns_msg, query: string, qtype: count, qclass: count, original_query: string)
    {
    local labels = split_string(query, /\./);
    if ( |labels| < 3 || |labels[0]| < min_label_len )
        return;
    local base = cat(labels[|labels| - 2], ".", labels[|labels| - 1]);
    SumStats::observe("dnstunnel.long", [$host=c$id$orig_h, $str=base], [$num=1]);
    }
