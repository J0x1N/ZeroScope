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
IP using a fixed Nmap profile. It also imports, stores and displays locally collected data.
The dashboard and target views only present that local data. Deterministic rules
organize and compare imported facts and do not assign
vulnerability severity or provide attack guidance. It does not scan subnets, execute
other enumeration tools, exploit targets, detect
vulnerabilities automatically, search CVEs, recommend exploits, attack credentials, integrate
AI or external APIs. It does not enable NSE or active service-version probes in the Nmap profile;
service names are port-based labels. Previously imported NSE output remains unclassified text.
Compact highlights are descriptive and do not recommend attacks.
These technical limitations alone do not establish exam compliance.

### Nmap version-detection review

The [Nmap version-detection manual](https://nmap.org/book/man-version-detection.html) describes
`-sV` as active probing and response matching to identify the service, product and possibly
version. Even then, identification may be incomplete or incorrect. Without `-sV`, the service
names in the current profiles are port-database labels, not confirmed service identities.

[Nmap's NSE documentation](https://nmap.org/book/nse-vscan.html) states that `-sV` also selects
applicable NSE `version` scripts automatically, even without `-sC`; these can exchange additional
protocol messages. [Nmap's script documentation](https://nmap.org/book/nse-usage.html) says the
`version` category is not classified `safe` or `intrusive`, and its output is blended with version
detection rather than reliably identifying every script in ordinary results. Effects and scripts
depend on the installed Nmap version, its data and the target. For example, Nmap documents that
version probes can cause some printers to print data and excludes TCP 9100 from version detection
by default. These are reasons to review the installed probes and scripts before enabling the option.
`--version-light` changes probe intensity; it should not be treated as a switch that disables the
NSE `version` category.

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
