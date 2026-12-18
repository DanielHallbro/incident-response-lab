// Windows YARA index. Points at the rule files you copy from the Linux agent
// into C:\yara\rules\ . YARA accepts forward slashes in include paths on Windows.
// -yara_rules in the Wazuh command points at this file.

include "C:/yara/rules/eicar.yar"
include "C:/yara/rules/webshell-sweep.yar"

// Add this once you copy the Valhalla set over, to match the Linux output exactly
// (EICAR plus SUSP_Just_EICAR_RID2C24):
// include "C:/yara/rules/valhalla-rules.yar"
