package main

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// ====================================================================
//  CATALOG (tool-specific knowledge base)
// ====================================================================

var catalog = []CatalogEntry{
	{
		ID: "IMP-SLEEP", Name: "Sleep / beacon interval", Category: "ImplantConfig", Platform: "cross",
		Tactic: "TA0011", Technique: "T1071", Severity: "low",
		Summary:   "Implant sleep interval between callbacks.",
		Detail:    "Implant sleep interval between callbacks. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Sleep / beacon interval", "# MITRE T1071"},
		Markers:   []string{"sleep\\s*=\\s*\\d+", "beacon.?interval", "callback_interval"},
		Detection: []string{"Hunt markers of Sleep / beacon interval", "Map to T1071", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1071"},
		Tags:      []string{"implant", "config"},
	},
	{
		ID: "IMP-JITTER", Name: "Jitter percent", Category: "ImplantConfig", Platform: "cross",
		Tactic: "TA0011", Technique: "T1071", Severity: "low",
		Summary:   "Randomization of sleep.",
		Detail:    "Randomization of sleep. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Jitter percent", "# MITRE T1071"},
		Markers:   []string{"jitter\\s*=\\s*\\d+", "jitter_percent"},
		Detection: []string{"Hunt markers of Jitter percent", "Map to T1071", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1071"},
		Tags:      []string{"implant", "config"},
	},
	{
		ID: "IMP-KILLDATE", Name: "Kill date", Category: "ImplantConfig", Platform: "cross",
		Tactic: "TA0005", Technique: "T1489", Severity: "medium",
		Summary:   "Self-disable after date.",
		Detail:    "Self-disable after date. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Kill date", "# MITRE T1489"},
		Markers:   []string{"kill.?date", "killdate\\s*="},
		Detection: []string{"Hunt markers of Kill date", "Map to T1489", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1489"},
		Tags:      []string{"implant", "config"},
	},
	{
		ID: "IMP-WORKINGHOURS", Name: "Working hours guard", Category: "ImplantConfig", Platform: "cross",
		Tactic: "TA0005", Technique: "T1497", Severity: "low",
		Summary:   "Only run during business hours.",
		Detail:    "Only run during business hours. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Working hours guard", "# MITRE T1497"},
		Markers:   []string{"working.?hours", "business.?hours"},
		Detection: []string{"Hunt markers of Working hours guard", "Map to T1497", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1497"},
		Tags:      []string{"implant", "config"},
	},
	{
		ID: "IMP-USERAGENT", Name: "Callback User-Agent", Category: "ImplantConfig", Platform: "cross",
		Tactic: "TA0011", Technique: "T1071.001", Severity: "low",
		Summary:   "HTTP User-Agent string.",
		Detail:    "HTTP User-Agent string. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Callback User-Agent", "# MITRE T1071.001"},
		Markers:   []string{"user.?agent\\s*=", "UserAgent"},
		Detection: []string{"Hunt markers of Callback User-Agent", "Map to T1071.001", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1071.001"},
		Tags:      []string{"implant", "config"},
	},
	{
		ID: "IMP-HOSTS", Name: "Callback host list", Category: "ImplantConfig", Platform: "cross",
		Tactic: "TA0011", Technique: "T1008", Severity: "medium",
		Summary:   "Comma-separated callback hosts.",
		Detail:    "Comma-separated callback hosts. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Callback host list", "# MITRE T1008"},
		Markers:   []string{"callback.?hosts?\\s*=", "c2.?hosts?\\s*="},
		Detection: []string{"Hunt markers of Callback host list", "Map to T1008", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1008"},
		Tags:      []string{"implant", "config"},
	},
	{
		ID: "IMP-PORT", Name: "Callback port", Category: "ImplantConfig", Platform: "cross",
		Tactic: "TA0011", Technique: "T1071", Severity: "low",
		Summary:   "C2 port.",
		Detail:    "C2 port. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Callback port", "# MITRE T1071"},
		Markers:   []string{"callback.?port\\s*=", "c2.?port\\s*="},
		Detection: []string{"Hunt markers of Callback port", "Map to T1071", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1071"},
		Tags:      []string{"implant", "config"},
	},
	{
		ID: "IMP-PROTOCOL", Name: "Transport protocol", Category: "ImplantConfig", Platform: "cross",
		Tactic: "TA0011", Technique: "T1071", Severity: "medium",
		Summary:   "http/https/dns/smb/mtls.",
		Detail:    "http/https/dns/smb/mtls. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Transport protocol", "# MITRE T1071"},
		Markers:   []string{"protocol\\s*=\\s*(https?|dns|smb|mtls)", "transport\\s*="},
		Detection: []string{"Hunt markers of Transport protocol", "Map to T1071", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1071"},
		Tags:      []string{"implant", "config"},
	},
	{
		ID: "IMP-PSK", Name: "Pre-shared key / PSK", Category: "ImplantConfig", Platform: "cross",
		Tactic: "TA0011", Technique: "T1573", Severity: "high",
		Summary:   "Symmetric key material in config.",
		Detail:    "Symmetric key material in config. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Pre-shared key / PSK", "# MITRE T1573"},
		Markers:   []string{"psk\\s*=", "shared.?key\\s*=", "aes.?key\\s*="},
		Detection: []string{"Hunt markers of Pre-shared key / PSK", "Map to T1573", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1573"},
		Tags:      []string{"implant", "config"},
	},
	{
		ID: "IMP-PUBKEY", Name: "Public key pin", Category: "ImplantConfig", Platform: "cross",
		Tactic: "TA0011", Technique: "T1573", Severity: "medium",
		Summary:   "Pinned server pubkey.",
		Detail:    "Pinned server pubkey. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Public key pin", "# MITRE T1573"},
		Markers:   []string{"public.?key\\s*=", "server.?key\\s*=", "spki"},
		Detection: []string{"Hunt markers of Public key pin", "Map to T1573", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1573"},
		Tags:      []string{"implant", "config"},
	},
	{
		ID: "IMP-PROXY", Name: "Proxy settings", Category: "ImplantConfig", Platform: "cross",
		Tactic: "TA0011", Technique: "T1090", Severity: "medium",
		Summary:   "Explicit proxy host:port.",
		Detail:    "Explicit proxy host:port. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Proxy settings", "# MITRE T1090"},
		Markers:   []string{"proxy\\s*=", "proxy.?host", "HTTPS_PROXY"},
		Detection: []string{"Hunt markers of Proxy settings", "Map to T1090", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1090"},
		Tags:      []string{"implant", "config"},
	},
	{
		ID: "IMP-SPAWNTO", Name: "Spawnto / injection target", Category: "ImplantConfig", Platform: "windows",
		Tactic: "TA0005", Technique: "T1055", Severity: "medium",
		Summary:   "Process used for injection.",
		Detail:    "Process used for injection. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Spawnto / injection target", "# MITRE T1055"},
		Markers:   []string{"spawnto\\s*=", "inject.?into"},
		Detection: []string{"Hunt markers of Spawnto / injection target", "Map to T1055", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1055"},
		Tags:      []string{"implant", "config"},
	},
	{
		ID: "IMP-PIPENAME", Name: "Named pipe name", Category: "ImplantConfig", Platform: "windows",
		Tactic: "TA0011", Technique: "T1090", Severity: "medium",
		Summary:   "SMB/pipe beacon name.",
		Detail:    "SMB/pipe beacon name. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Named pipe name", "# MITRE T1090"},
		Markers:   []string{"pipe.?name\\s*=", "named.?pipe\\s*="},
		Detection: []string{"Hunt markers of Named pipe name", "Map to T1090", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1090"},
		Tags:      []string{"implant", "config"},
	},
	{
		ID: "IMP-URI", Name: "Callback URI path", Category: "ImplantConfig", Platform: "cross",
		Tactic: "TA0011", Technique: "T1071.001", Severity: "low",
		Summary:   "HTTP path for beacon.",
		Detail:    "HTTP path for beacon. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Callback URI path", "# MITRE T1071.001"},
		Markers:   []string{"uri\\s*=\\s*\\\"?/", "callback.?path\\s*="},
		Detection: []string{"Hunt markers of Callback URI path", "Map to T1071.001", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1071.001"},
		Tags:      []string{"implant", "config"},
	},
	{
		ID: "IMP-HEADERS", Name: "Custom headers", Category: "ImplantConfig", Platform: "cross",
		Tactic: "TA0011", Technique: "T1071.001", Severity: "low",
		Summary:   "Extra HTTP headers.",
		Detail:    "Extra HTTP headers. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Custom headers", "# MITRE T1071.001"},
		Markers:   []string{"headers?\\s*=", "custom.?header"},
		Detection: []string{"Hunt markers of Custom headers", "Map to T1071.001", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1071.001"},
		Tags:      []string{"implant", "config"},
	},
	{
		ID: "IMP-ENCODE", Name: "Encoding layer", Category: "ImplantConfig", Platform: "cross",
		Tactic: "TA0005", Technique: "T1132", Severity: "medium",
		Summary:   "base64/netbios/mask encoding.",
		Detail:    "base64/netbios/mask encoding. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Encoding layer", "# MITRE T1132"},
		Markers:   []string{"encoding\\s*=\\s*(base64|netbios|mask)", "encoder\\s*="},
		Detection: []string{"Hunt markers of Encoding layer", "Map to T1132", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1132"},
		Tags:      []string{"implant", "config"},
	},
	{
		ID: "IMP-OBFUS", Name: "Obfuscation flag", Category: "ImplantConfig", Platform: "cross",
		Tactic: "TA0005", Technique: "T1027", Severity: "medium",
		Summary:   "Strings obfuscated in implant.",
		Detail:    "Strings obfuscated in implant. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Obfuscation flag", "# MITRE T1027"},
		Markers:   []string{"obfuscat", "string.?encrypt"},
		Detection: []string{"Hunt markers of Obfuscation flag", "Map to T1027", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1027"},
		Tags:      []string{"implant", "config"},
	},
	{
		ID: "IMP-ANTIDEBUG", Name: "Anti-debug checks", Category: "ImplantConfig", Platform: "cross",
		Tactic: "TA0005", Technique: "T1622", Severity: "medium",
		Summary:   "IsDebuggerPresent / timing checks.",
		Detail:    "IsDebuggerPresent / timing checks. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Anti-debug checks", "# MITRE T1622"},
		Markers:   []string{"anti.?debug", "IsDebuggerPresent", "CheckRemoteDebugger"},
		Detection: []string{"Hunt markers of Anti-debug checks", "Map to T1622", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1622"},
		Tags:      []string{"implant", "config"},
	},
	{
		ID: "IMP-ANTIVM", Name: "Anti-VM checks", Category: "ImplantConfig", Platform: "cross",
		Tactic: "TA0005", Technique: "T1497.001", Severity: "medium",
		Summary:   "CPUID / MAC OUI / driver checks.",
		Detail:    "CPUID / MAC OUI / driver checks. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Anti-VM checks", "# MITRE T1497.001"},
		Markers:   []string{"anti.?vm", "anti.?sandbox", "VMware|VirtualBox|VBox"},
		Detection: []string{"Hunt markers of Anti-VM checks", "Map to T1497.001", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1497.001"},
		Tags:      []string{"implant", "config"},
	},
	{
		ID: "IMP-PERSIST", Name: "Persistence mode", Category: "ImplantConfig", Platform: "cross",
		Tactic: "TA0003", Technique: "T1547", Severity: "high",
		Summary:   "Implant persists via service/runkey/task.",
		Detail:    "Implant persists via service/runkey/task. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Persistence mode", "# MITRE T1547"},
		Markers:   []string{"persist(ence)?\\s*=", "install.?method"},
		Detection: []string{"Hunt markers of Persistence mode", "Map to T1547", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1547"},
		Tags:      []string{"implant", "config"},
	},
	{
		ID: "IMP-PRIV", Name: "Requested privileges", Category: "ImplantConfig", Platform: "windows",
		Tactic: "TA0004", Technique: "T1134", Severity: "medium",
		Summary:   "SeDebug etc requested at start.",
		Detail:    "SeDebug etc requested at start. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Requested privileges", "# MITRE T1134"},
		Markers:   []string{"require.?priv", "SeDebugPrivilege"},
		Detection: []string{"Hunt markers of Requested privileges", "Map to T1134", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1134"},
		Tags:      []string{"implant", "config"},
	},
	{
		ID: "IMP-MUTANT", Name: "Mutex / named event", Category: "ImplantConfig", Platform: "windows",
		Tactic: "TA0005", Technique: "T1070", Severity: "low",
		Summary:   "Single-instance mutex name.",
		Detail:    "Single-instance mutex name. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Mutex / named event", "# MITRE T1070"},
		Markers:   []string{"mutex\\s*=", "mutant\\s*=", "named.?event"},
		Detection: []string{"Hunt markers of Mutex / named event", "Map to T1070", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1070"},
		Tags:      []string{"implant", "config"},
	},
	{
		ID: "IMP-DLL", Name: "Export / reflective DLL", Category: "ImplantConfig", Platform: "windows",
		Tactic: "TA0005", Technique: "T1620", Severity: "medium",
		Summary:   "Reflective DLL load markers.",
		Detail:    "Reflective DLL load markers. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Export / reflective DLL", "# MITRE T1620"},
		Markers:   []string{"reflective.?dll", "DllMain", "ReflectiveLoader"},
		Detection: []string{"Hunt markers of Export / reflective DLL", "Map to T1620", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1620"},
		Tags:      []string{"implant", "config"},
	},
	{
		ID: "IMP-SHELLCODE", Name: "Shellcode blob markers", Category: "ImplantConfig", Platform: "cross",
		Tactic: "TA0005", Technique: "T1055", Severity: "high",
		Summary:   "Embedded shellcode hex/base64 blobs.",
		Detail:    "Embedded shellcode hex/base64 blobs. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Shellcode blob markers", "# MITRE T1055"},
		Markers:   []string{"shellcode", "\\\\x90\\\\x90\\\\x90", "buf\\s*=\\s*\\\""},
		Detection: []string{"Hunt markers of Shellcode blob markers", "Map to T1055", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1055"},
		Tags:      []string{"implant", "config"},
	},
	{
		ID: "IMP-STAGE", Name: "Stager URL", Category: "ImplantConfig", Platform: "cross",
		Tactic: "TA0011", Technique: "T1105", Severity: "high",
		Summary:   "URL of second-stage payload.",
		Detail:    "URL of second-stage payload. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Stager URL", "# MITRE T1105"},
		Markers:   []string{"stager.?url\\s*=", "stage.?url\\s*=", "payload.?url"},
		Detection: []string{"Hunt markers of Stager URL", "Map to T1105", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1105"},
		Tags:      []string{"implant", "config"},
	},
	{
		ID: "IMP-USER", Name: "Run-as user guard", Category: "ImplantConfig", Platform: "cross",
		Tactic: "TA0005", Technique: "T1497", Severity: "low",
		Summary:   "Only run if certain user logged in.",
		Detail:    "Only run if certain user logged in. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Run-as user guard", "# MITRE T1497"},
		Markers:   []string{"required.?user\\s*=", "run.?as\\s*="},
		Detection: []string{"Hunt markers of Run-as user guard", "Map to T1497", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1497"},
		Tags:      []string{"implant", "config"},
	},
	{
		ID: "IMP-DOMAIN", Name: "Domain join guard", Category: "ImplantConfig", Platform: "cross",
		Tactic: "TA0005", Technique: "T1497", Severity: "low",
		Summary:   "Only run on domain-joined hosts.",
		Detail:    "Only run on domain-joined hosts. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Domain join guard", "# MITRE T1497"},
		Markers:   []string{"require.?domain", "domain.?joined"},
		Detection: []string{"Hunt markers of Domain join guard", "Map to T1497", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1497"},
		Tags:      []string{"implant", "config"},
	},
	{
		ID: "IMP-PROCESS", Name: "Parent process guard", Category: "ImplantConfig", Platform: "cross",
		Tactic: "TA0005", Technique: "T1497", Severity: "low",
		Summary:   "Only run under expected parent.",
		Detail:    "Only run under expected parent. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Parent process guard", "# MITRE T1497"},
		Markers:   []string{"required.?parent", "parent.?process"},
		Detection: []string{"Hunt markers of Parent process guard", "Map to T1497", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1497"},
		Tags:      []string{"implant", "config"},
	},
	{
		ID: "IMP-IOC-IP", Name: "Hardcoded C2 IP IOC", Category: "ImplantConfig", Platform: "cross",
		Tactic: "TA0011", Technique: "T1071", Severity: "high",
		Summary:   "Literal IPv4 C2 address in config.",
		Detail:    "Literal IPv4 C2 address in config. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Hardcoded C2 IP IOC", "# MITRE T1071"},
		Markers:   []string{"\\b(?:(?:25[0-5]|2[0-4]\\d|[01]?\\d\\d?)\\.){3}(?:25[0-5]|2[0-4]\\d|[01]?\\d\\d?)\\b"},
		Detection: []string{"Hunt markers of Hardcoded C2 IP IOC", "Map to T1071", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1071"},
		Tags:      []string{"implant", "config"},
	},
	{
		ID: "IMP-IOC-DOMAIN", Name: "Hardcoded C2 domain IOC", Category: "ImplantConfig", Platform: "cross",
		Tactic: "TA0011", Technique: "T1071", Severity: "high",
		Summary:   "Literal C2 domain.",
		Detail:    "Literal C2 domain. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Hardcoded C2 domain IOC", "# MITRE T1071"},
		Markers:   []string{"c2\\.[a-z0-9.-]+\\.[a-z]{2,}", "beacon\\.[a-z0-9.-]+"},
		Detection: []string{"Hunt markers of Hardcoded C2 domain IOC", "Map to T1071", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1071"},
		Tags:      []string{"implant", "config"},
	},
	{
		ID: "IMP-IOC-HASH", Name: "Payload hash reference", Category: "ImplantConfig", Platform: "cross",
		Tactic: "TA0005", Technique: "T1070", Severity: "low",
		Summary:   "SHA256 of expected stage.",
		Detail:    "SHA256 of expected stage. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Payload hash reference", "# MITRE T1070"},
		Markers:   []string{"sha256\\s*=\\s*[a-fA-F0-9]{64}", "payload.?hash"},
		Detection: []string{"Hunt markers of Payload hash reference", "Map to T1070", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1070"},
		Tags:      []string{"implant", "config"},
	},
	{
		ID: "IMP-CHANNEL-DNS", Name: "DNS channel enabled", Category: "ImplantConfig", Platform: "cross",
		Tactic: "TA0011", Technique: "T1071.004", Severity: "high",
		Summary:   "DNS transport selected.",
		Detail:    "DNS transport selected. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# DNS channel enabled", "# MITRE T1071.004"},
		Markers:   []string{"channel\\s*=\\s*dns", "dns.?enabled\\s*=\\s*true"},
		Detection: []string{"Hunt markers of DNS channel enabled", "Map to T1071.004", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1071.004"},
		Tags:      []string{"implant", "config"},
	},
	{
		ID: "IMP-CHANNEL-HTTP", Name: "HTTP channel enabled", Category: "ImplantConfig", Platform: "cross",
		Tactic: "TA0011", Technique: "T1071.001", Severity: "medium",
		Summary:   "HTTP transport selected.",
		Detail:    "HTTP transport selected. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# HTTP channel enabled", "# MITRE T1071.001"},
		Markers:   []string{"channel\\s*=\\s*https?", "http.?enabled"},
		Detection: []string{"Hunt markers of HTTP channel enabled", "Map to T1071.001", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1071.001"},
		Tags:      []string{"implant", "config"},
	},
	{
		ID: "IMP-CHANNEL-SMB", Name: "SMB channel enabled", Category: "ImplantConfig", Platform: "windows",
		Tactic: "TA0011", Technique: "T1071", Severity: "medium",
		Summary:   "SMB transport selected.",
		Detail:    "SMB transport selected. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# SMB channel enabled", "# MITRE T1071"},
		Markers:   []string{"channel\\s*=\\s*smb", "smb.?enabled"},
		Detection: []string{"Hunt markers of SMB channel enabled", "Map to T1071", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1071"},
		Tags:      []string{"implant", "config"},
	},
	{
		ID: "IMP-WATCHDOG", Name: "Watchdog / restart loop", Category: "ImplantConfig", Platform: "cross",
		Tactic: "TA0003", Technique: "T1547", Severity: "medium",
		Summary:   "Watchdog restarts implant on crash.",
		Detail:    "Watchdog restarts implant on crash. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Watchdog / restart loop", "# MITRE T1547"},
		Markers:   []string{"watchdog", "respawn", "keepalive.?loop"},
		Detection: []string{"Hunt markers of Watchdog / restart loop", "Map to T1547", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1547"},
		Tags:      []string{"implant", "config"},
	},
	{
		ID: "IMP-CONFIG-B64", Name: "Base64-encoded config blob", Category: "ImplantConfig", Platform: "cross",
		Tactic: "TA0005", Technique: "T1027", Severity: "medium",
		Summary:   "Entire config stored as base64.",
		Detail:    "Entire config stored as base64. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Base64-encoded config blob", "# MITRE T1027"},
		Markers:   []string{"config\\s*=\\s*[A-Za-z0-9+/=]{40,}"},
		Detection: []string{"Hunt markers of Base64-encoded config blob", "Map to T1027", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1027"},
		Tags:      []string{"implant", "config"},
	},
	{
		ID: "IMP-CONFIG-XOR", Name: "XOR-encoded config", Category: "ImplantConfig", Platform: "cross",
		Tactic: "TA0005", Technique: "T1027.007", Severity: "medium",
		Summary:   "Config XOR'd with a key.",
		Detail:    "Config XOR'd with a key. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# XOR-encoded config", "# MITRE T1027.007"},
		Markers:   []string{"xor.?key\\s*=", "config.?xor"},
		Detection: []string{"Hunt markers of XOR-encoded config", "Map to T1027.007", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1027.007"},
		Tags:      []string{"implant", "config"},
	},
	{
		ID: "IMP-STACK", Name: "Call-stack spoof flag", Category: "ImplantConfig", Platform: "windows",
		Tactic: "TA0005", Technique: "T1055", Severity: "medium",
		Summary:   "Spoof call stacks for API calls.",
		Detail:    "Spoof call stacks for API calls. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Call-stack spoof flag", "# MITRE T1055"},
		Markers:   []string{"stack.?spoof", "call.?stack.?spoof"},
		Detection: []string{"Hunt markers of Call-stack spoof flag", "Map to T1055", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1055"},
		Tags:      []string{"implant", "config"},
	},
	{
		ID: "IMP-INDIRECT", Name: "Indirect syscalls flag", Category: "ImplantConfig", Platform: "windows",
		Tactic: "TA0005", Technique: "T1106", Severity: "high",
		Summary:   "Use indirect syscalls.",
		Detail:    "Use indirect syscalls. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Indirect syscalls flag", "# MITRE T1106"},
		Markers:   []string{"indirect.?syscall", "halo.?gate", "hell.?gate"},
		Detection: []string{"Hunt markers of Indirect syscalls flag", "Map to T1106", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1106"},
		Tags:      []string{"implant", "config"},
	},
	{
		ID: "IMP-ETW", Name: "ETW bypass flag", Category: "ImplantConfig", Platform: "windows",
		Tactic: "TA0005", Technique: "T1562.006", Severity: "high",
		Summary:   "Patch/disable ETW on start.",
		Detail:    "Patch/disable ETW on start. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# ETW bypass flag", "# MITRE T1562.006"},
		Markers:   []string{"etw.?bypass", "disable.?etw", "patch.?etw"},
		Detection: []string{"Hunt markers of ETW bypass flag", "Map to T1562.006", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1562.006"},
		Tags:      []string{"implant", "config"},
	},
	{
		ID: "IMP-AMSI", Name: "AMSI bypass flag", Category: "ImplantConfig", Platform: "windows",
		Tactic: "TA0005", Technique: "T1562.001", Severity: "high",
		Summary:   "AMSI bypass on start.",
		Detail:    "AMSI bypass on start. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# AMSI bypass flag", "# MITRE T1562.001"},
		Markers:   []string{"amsi.?bypass", "disable.?amsi", "patch.?amsi"},
		Detection: []string{"Hunt markers of AMSI bypass flag", "Map to T1562.001", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1562.001"},
		Tags:      []string{"implant", "config"},
	},
	{
		ID: "IMP-SLEEP-ENCRYPT", Name: "Sleep obfuscation / encrypt", Category: "ImplantConfig", Platform: "windows",
		Tactic: "TA0005", Technique: "T1027", Severity: "medium",
		Summary:   "Encrypt implant memory during sleep.",
		Detail:    "Encrypt implant memory during sleep. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Sleep obfuscation / encrypt", "# MITRE T1027"},
		Markers:   []string{"sleep.?encrypt", "sleep.?obf", "ekko|foliage|zilean"},
		Detection: []string{"Hunt markers of Sleep obfuscation / encrypt", "Map to T1027", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1027"},
		Tags:      []string{"implant", "config"},
	},
	{
		ID: "IMP-MODULE", Name: "Loaded module list", Category: "ImplantConfig", Platform: "cross",
		Tactic: "TA0005", Technique: "T1129", Severity: "low",
		Summary:   "Configured post-ex modules.",
		Detail:    "Configured post-ex modules. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Loaded module list", "# MITRE T1129"},
		Markers:   []string{"modules?\\s*=", "postex.?module"},
		Detection: []string{"Hunt markers of Loaded module list", "Map to T1129", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1129"},
		Tags:      []string{"implant", "config"},
	},
	{
		ID: "IMP-OPERATOR", Name: "Operator / campaign tag", Category: "ImplantConfig", Platform: "cross",
		Tactic: "TA0011", Technique: "T1071", Severity: "info",
		Summary:   "Campaign or operator identifier.",
		Detail:    "Campaign or operator identifier. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Operator / campaign tag", "# MITRE T1071"},
		Markers:   []string{"operator\\s*=", "campaign\\s*=", "project\\s*="},
		Detection: []string{"Hunt markers of Operator / campaign tag", "Map to T1071", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1071"},
		Tags:      []string{"implant", "config"},
	},
	{
		ID: "IMP-VERSION", Name: "Implant version string", Category: "ImplantConfig", Platform: "cross",
		Tactic: "TA0011", Technique: "T1071", Severity: "info",
		Summary:   "Version marker for IOC clustering.",
		Detail:    "Version marker for IOC clustering. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Implant version string", "# MITRE T1071"},
		Markers:   []string{"implant.?version\\s*=", "agent.?version\\s*="},
		Detection: []string{"Hunt markers of Implant version string", "Map to T1071", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1071"},
		Tags:      []string{"implant", "config"},
	},
}

// catalogByID returns the entry with the given id, or ok=false.
func catalogByID(id string) (CatalogEntry, bool) {
	for _, e := range catalog {
		if strings.EqualFold(e.ID, id) {
			return e, true
		}
	}
	return CatalogEntry{}, false
}

// categories returns the sorted distinct category set in the catalog.
func categories() []string {
	seen := map[string]bool{}
	var out []string
	for _, e := range catalog {
		if e.Category != "" && !seen[e.Category] {
			seen[e.Category] = true
			out = append(out, e.Category)
		}
	}
	sort.Strings(out)
	return out
}

// platforms returns the sorted distinct platform set in the catalog.
func platforms() []string {
	seen := map[string]bool{}
	var out []string
	for _, e := range catalog {
		if e.Platform != "" && !seen[e.Platform] {
			seen[e.Platform] = true
			out = append(out, e.Platform)
		}
	}
	sort.Strings(out)
	return out
}

// tactics returns the sorted distinct MITRE tactic set.
func tactics() []string {
	seen := map[string]bool{}
	var out []string
	for _, e := range catalog {
		if e.Tactic != "" && !seen[e.Tactic] {
			seen[e.Tactic] = true
			out = append(out, e.Tactic)
		}
	}
	sort.Strings(out)
	return out
}

// searchCatalog matches a free-text query against most text fields.
func searchCatalog(q string) []CatalogEntry {
	q = strings.ToLower(strings.TrimSpace(q))
	if q == "" {
		return nil
	}
	terms := strings.Fields(q)
	var out []CatalogEntry
	for _, e := range catalog {
		hay := strings.ToLower(strings.Join([]string{e.ID, e.Name, e.Category, e.Platform, e.Tactic, e.Technique, e.Summary, e.Detail, strings.Join(e.Commands, " "), strings.Join(e.Tags, " ")}, " "))
		all := true
		for _, t := range terms {
			if !strings.Contains(hay, t) {
				all = false
				break
			}
		}
		if all {
			out = append(out, e)
		}
	}
	return out
}

// filterByCategory returns catalog entries in a category (case-insensitive).
func filterByCategory(cat string) []CatalogEntry {
	var out []CatalogEntry
	for _, e := range catalog {
		if strings.EqualFold(e.Category, cat) {
			out = append(out, e)
		}
	}
	return out
}

// filterByPlatform returns catalog entries for a platform.
func filterByPlatform(p string) []CatalogEntry {
	var out []CatalogEntry
	for _, e := range catalog {
		if strings.EqualFold(e.Platform, p) || strings.EqualFold(e.Platform, "any") || strings.EqualFold(e.Platform, "cross") {
			out = append(out, e)
		}
	}
	return out
}

// ====================================================================
//  CATALOG BROWSER (shared interactive + CLI views)
// ====================================================================

// printCatalogTable prints a compact table of entries.
func printCatalogTable(entries []CatalogEntry) {
	if len(entries) == 0 {
		warnMsg("No catalog entries match.")
		return
	}
	rows := [][]string{}
	for _, e := range entries {
		rows = append(rows, []string{e.ID, trunc(e.Name, 34), e.Platform, strings.ToUpper(e.Severity), e.Technique})
	}
	table([]string{"ID", "NAME", "PLATFORM", "SEV", "MITRE"}, rows)
	fmt.Println()
	info(fmt.Sprintf("%d entr%s.", len(entries), plural(len(entries))))
}

// showEntry prints a full catalog entry card.
func showEntry(e CatalogEntry) {
	fmt.Println()
	fmt.Println("  " + col("╭─ "+e.ID+" — "+e.Name, CY+B))
	fmt.Println("  " + col("│ Category : ", DR) + col(e.Category, W))
	fmt.Println("  " + col("│ Platform : ", DR) + col(e.Platform, W))
	fmt.Println("  " + col("│ Severity : ", DR) + col(strings.ToUpper(e.Severity), sevColor(e.Severity)))
	fmt.Println("  " + col("│ Tactic   : ", DR) + col(e.Tactic, W))
	fmt.Println("  " + col("│ Technique: ", DR) + col(e.Technique, W))
	fmt.Println("  " + col("╰─", DR))
	fmt.Println("  " + col("Summary: ", CY+B) + col(e.Summary, W))
	if e.Detail != "" {
		fmt.Println()
		for _, ln := range wrap(e.Detail, 78) {
			fmt.Println("    " + col(ln, GY))
		}
	}
	if len(e.Commands) > 0 {
		fmt.Println()
		fmt.Println("  " + col("Example / reference commands:", CY+B))
		for _, c := range e.Commands {
			fmt.Println("    " + col("$ ", DR) + col(c, W))
		}
	}
	if len(e.Markers) > 0 {
		fmt.Println()
		fmt.Println("  " + col("Scan markers (regex):", CY+B))
		for _, m := range e.Markers {
			fmt.Println("    " + col(m, YLW))
		}
	}
	if len(e.Detection) > 0 {
		fmt.Println()
		fmt.Println("  " + col("Detection guidance:", CY+B))
		for _, d := range e.Detection {
			fmt.Println("    " + col("• "+d, W))
		}
	}
	if len(e.Refs) > 0 {
		fmt.Println()
		fmt.Println("  " + col("References: ", DIM) + col(strings.Join(e.Refs, "  "), GY))
	}
}

// ====================================================================
//  GENERIC PLANNER (catalog -> prioritized action plan)
// ====================================================================

// genericPlan ranks catalog entries into a prioritized, MITRE-tagged plan.
func genericPlan() {
	clear()
	banner()
	fmt.Println("  " + col("⬡  PRIORITIZED PLAN (catalog-ranked)", CY+B))
	line(64)
	entries := append([]CatalogEntry{}, catalog...)
	sort.SliceStable(entries, func(i, j int) bool {
		return sevRank[strings.ToLower(entries[i].Severity)] > sevRank[strings.ToLower(entries[j].Severity)]
	})
	rows := [][]string{}
	for i, e := range entries {
		if i >= 25 {
			break
		}
		rows = append(rows, []string{strconv.Itoa(i + 1), e.ID, trunc(e.Name, 30), strings.ToUpper(e.Severity), e.Technique})
	}
	table([]string{"#", "ID", "STEP", "SEV", "MITRE"}, rows)
}

// genericDemo runs a synthetic self-contained scan over an embedded sample.
func genericDemo() {
	clear()
	banner()
	fmt.Println("  " + col("⬡  DEMO — synthetic self-contained run", CY+B))
	line(64)
	sample := demoSample()
	fs := scanReader("demo-sample.txt", strings.NewReader(sample))
	rep := buildReport("demo", "demo-sample.txt", fs)
	printFindings(rep)
}

// ====================================================================
//  DEMO SAMPLE + PLAN REPORT (hooks; tools may override planReportFn)
// ====================================================================

func demoSample() string {
	return "# synthetic OImplant sample (authorized lab)\nsleep = 60000\njitter = 20\nkilldate = 2027-06-01\nprotocol = https\ncallback_hosts = 198.51.100.10,c2.lab.example\npsk = 5f4dcc3b5aa765d61d8327deb882cf99\namsi_bypass = true\netw_bypass = true\npersist = runkey\nspawnto = C:\\\\Windows\\\\System32\\\\rundll32.exe\nstager_url = https://198.51.100.10/stage\nuser_agent = Mozilla/5.0 (Windows NT 10.0)\nmutex = Global\\\\MsUpdateSvc\nconfig = c2xlZXA9MzAwMDA=\n"
}

// catalogAsFindings turns the catalog into findings for a reference dump.
func catalogAsFindings() []Finding {
	var fs []Finding
	for _, e := range catalog {
		fs = append(fs, Finding{
			RuleID:    e.ID,
			Title:     e.Name,
			Severity:  e.Severity,
			Score:     sevWeight[strings.ToLower(e.Severity)],
			Tactic:    e.Tactic,
			Technique: e.Technique,
			Detail:    e.Summary,
			Detection: strings.Join(e.Detection, "; "),
			Refs:      e.Refs,
			Fprint:    fingerprint(e.ID),
		})
	}
	return fs
}

// entriesToFindings converts catalog entries into findings for export.
func entriesToFindings(entries []CatalogEntry) []Finding {
	var fs []Finding
	for _, e := range entries {
		fs = append(fs, Finding{
			RuleID: e.ID, Title: e.Name, Severity: e.Severity,
			Score: sevWeight[strings.ToLower(e.Severity)], Tactic: e.Tactic,
			Technique: e.Technique, Detail: e.Summary,
			Detection: strings.Join(e.Detection, "; "), Refs: e.Refs,
			Fprint: fingerprint(e.ID),
		})
	}
	return fs
}

// printCatalogStatsText prints catalog stats as plain text (CLI).
func printCatalogStatsText() {
	bySev := map[string]int{}
	byCat := map[string]int{}
	markers := 0
	for _, e := range catalog {
		bySev[strings.ToLower(e.Severity)]++
		byCat[e.Category]++
		markers += len(e.Markers)
	}
	fmt.Printf("%s catalog: %d entries, %d markers, %d categories\n", APPNAME, len(catalog), markers, len(byCat))
	for _, s := range []string{"critical", "high", "medium", "low", "info"} {
		if bySev[s] > 0 {
			fmt.Printf("  %-9s %d\n", s, bySev[s])
		}
	}
	var cs []string
	for c := range byCat {
		cs = append(cs, c)
	}
	sort.Strings(cs)
	for _, c := range cs {
		fmt.Printf("  [cat] %-28s %d\n", c, byCat[c])
	}
}
