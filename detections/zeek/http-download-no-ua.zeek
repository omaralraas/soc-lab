##! Flag scripts/executables fetched over plain HTTP from the internet *without* a User-Agent.
##!
##! Browsers always send a User-Agent; .NET WebClient, many loaders and stagers do not.
##! Raises HTTPDownload::No_User_Agent in notice.log.
##! MITRE ATT&CK: T1105 (ingress tool transfer).

@load base/frameworks/notice
@load base/protocols/http

module HTTPDownload;

export {
    redef enum Notice::Type += { No_User_Agent };
    const risky_ext = /\.(ps1|exe|dll|hta|vbs|js|bat|scr)(\?.*)?$/ &redef;
}

event http_message_done(c: connection, is_orig: bool, stat: http_message_stat)
    {
    if ( ! is_orig || ! c?$http || ! c$http?$uri )
        return;
    if ( c$http?$user_agent )
        return;
    if ( ! Site::is_local_addr(c$id$orig_h) || Site::is_local_addr(c$id$resp_h) )
        return;
    if ( risky_ext !in to_lower(c$http$uri) )
        return;
    NOTICE([$note=No_User_Agent, $conn=c,
            $msg=fmt("%s downloaded %s%s with no User-Agent", c$id$orig_h,
                     c$http?$host ? c$http$host : cat(c$id$resp_h), c$http$uri),
            $sub=c$http$uri, $identifier=cat(c$id$orig_h, c$http$uri)]);
    }
