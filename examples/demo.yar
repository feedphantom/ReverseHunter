/*
   Synthetic example rule for ReverseHunter's "Your YARA rules" workspace.
   It matches only the inert synthetic demo binaries generated in code
   (gateway.example.test / 192.0.2.42 are reserved, non-routable values).
   A match is an investigative lead, not a malware verdict.
*/
rule ReverseHunter_Synthetic_Demo : demo inert
{
    meta:
        description = "ReverseHunter synthetic demo strings"
        author = "ReverseHunter"
    strings:
        $gateway = "gateway.example.test" ascii wide
        $mutex = "Global\\ReverseHunterDemoMutex" ascii wide
        $banner = "ReverseHunter synthetic demo" ascii wide
    condition:
        2 of them
}
