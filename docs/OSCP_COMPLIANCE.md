# OSCP+ compliance

**Compatibility with OSCP+ rules and specific approval of ZeroScope are not confirmed.**
ZeroScope is not represented as approved or permitted for use during an exam.

The user reports a response from OffSec on 3 December 2026 permitting custom tools and
automatic enumeration under the exam restrictions, prohibiting automated exploitation, and
requiring knowledge and disclosure of the full code, commands and output. This is not specific
approval of ZeroScope.
The use of AI assistance during prior development remains unresolved. Private audit archives
can include recorded commands, output, captured source files and original evidence; they may
contain secrets. A redacted archive omits source and original evidence and is not a complete
record of output. Neither archive establishes compliance. Earlier commands and output outside
captured streams are not recorded, and a captured file fingerprint does not prove bytecode.
For exam use, retain a stable release and its complete source and do not modify it during use.
The student must review the applicable rules and assemble the required complete documentation.
The exam guide currently asks for scripts and PoCs as text inside the submitted PDF; the private
ZIP is a working audit artifact and is not itself the specified exam submission format.

The current phase can run a confirmed TCP connect inventory against one explicitly authorized
IP using a fixed Nmap profile, optional HTTP(S) HEAD requests and a TLS handshake. It also imports,
stores and displays locally collected data.
The dashboard and target views only present that local data. Deterministic rules
organize and compare imported facts and do not assign
vulnerability severity or provide attack guidance. It does not scan subnets, execute
unconfigured enumeration tools, exploit targets, detect
vulnerabilities automatically, search CVEs, recommend exploits, attack credentials, integrate
AI or external APIs. It does not enable NSE or active service-version probes in the Nmap profile;
service names are port-based labels. Previously imported NSE output remains unclassified text.
Gobuster requests use a bounded user-supplied wordlist; redirects are not followed. TLS certificate
trust is not verified, and its metadata is descriptive only. DNS and other protocol adapters are
not enabled. Requests may still cause state changes on servers that do not honor HEAD semantics.
Compact highlights are descriptive and do not recommend attacks.
These technical limitations alone do not establish exam compliance.

### Nmap version-detection review

The [Nmap version-detection manual](https://nmap.org/book/man-version-detection.html) describes
`-sV` as active probing and response matching to identify the service, product and possibly
version. Even then, identification may be incomplete or incorrect. Without `-sV`, the service
names in the current profiles are port-database labels, not confirmed service identities.

[Nmap's NSE documentation](https://nmap.org/book/nse-vscan.html) states that `-sV` also selects
applicable NSE `version` scripts automatically, even without `-sC`; these can exchange additional
protocol messages. [Nmap's script documentation](https://nmap.org/book/nse-usage.html) describes
`version` as exempt from the usual `safe`/`intrusive` categorization rule; individual scripts may
have additional categories. Its output is blended with version
detection rather than reliably identifying every script in ordinary results. Effects and scripts
depend on the installed Nmap version, its data and the target. For example, Nmap documents that
version probes can cause some printers to print data and excludes TCP 9100 from version detection
by default. These are reasons to review the installed probes and scripts before enabling the option.
`--version-light` changes probe intensity; it should not be treated as a switch that disables the
NSE `version` category.

Concrete upstream examples show why the category alone is insufficient to restrict behavior:
[wdb-version](https://nmap.org/nsedoc/scripts/wdb-version.html) is categorized both `version`
and `vuln`, while [iec61850-mms](https://nmap.org/nsedoc/scripts/iec61850-mms.html) is categorized
both `version` and `intrusive`. These examples do not establish which scripts would run for a
particular TCP target: selection depends on the installed version, target and script rules. They
do show that `-sV` alone does not provide the requested reviewed component allowlist. The exact
installed script database, scripts, libraries and probe data would need identification and review;
their contents may differ from upstream. ZeroScope therefore does not enable active identification.

For externally collected Nmap XML, `table` and `probed` are values reported by the source, not a
guarantee that the data is correct. The stored confidence is Nmap's scale, not a probability, and
the XML does not establish which specific probes or scripts produced a given result. Importing
such XML does not execute its scripts. Do not infer vulnerabilities from versions or labels.

The [OffSec exam guide](https://help.offsec.com/hc/en-us/articles/360040165632-OSCP-Exam-Guide)
permits Nmap and its scripting engine while prohibiting automated exploitation tools, mass
vulnerability scanners and prohibited features of otherwise allowed tools. The candidate must
understand the functions and external utilities used. Version detection is not by itself a claim
of exploitation, and general permission for NSE is not blanket approval of every script or use.
The applicability of the rules to any proposed configuration requires review against the current
guide. No approval of ZeroScope or clarification of prior AI-assisted development is inferred.
`-sV` and NSE remain disabled in all ZeroScope execution profiles pending review.

Before any exam use, consult the current official exam rules and obtain the necessary
confirmation from OffSec. Future features require separate authorization and review.
