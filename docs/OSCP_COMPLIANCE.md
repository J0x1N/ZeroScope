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

Before any exam use, consult the current official exam rules and obtain the necessary
confirmation from OffSec. Future features require separate authorization and review.
