# Credits and Acknowledgments

## NightFyre Frameworks
### PS5 ELF Reconstructor

This project adapts existing PlayStation reverse-engineering research,
techniques and community-developed implementations into a standalone
toolchain for PS5 ELF reconstruction and static analysis.

Credit belongs to the original developers and researchers whose work
made this project possible.

## Upstream Developers and Contributors

### flatz / Aleksei Kulaev

PS5 ELF research and IDA PS5 ELF plugin.

### SiSTR0

Contributor to the IDA PS5 ELF plugin.

### buzzer-re

Contributor to the IDA PS5 ELF plugin.

### Igor Skochinsky

Original author of the GCC exception table and EH frame
parser/formatter for IDA.

Copyright (c) 2012 Igor Skochinsky.

### Julien Legay (julienlgy)

Developer of PS5-SELF-TO-ELF.

### NightFyre / xCENTx

Adaptation.

## Upstream References

### IDA PS5 ELF Plugin

Repository:
https://github.com/flatz/ida_ps5_elf_plugin

Reviewed revision:
d850009e0c8af2175560ea69990f5c6f12a7c33b

Contributors:
- Aleksei / Alexey Kulaev
- SiSTR0
- buzzer-re

### GCC Exception Table Parser

Author: Igor Skochinsky

Upstream file: python/gcc_extab.py

https://github.com/flatz/ida_ps5_elf_plugin/blob/d850009e0c8af2175560ea69990f5c6f12a7c33b/python/gcc_extab.py

### PS5-SELF-TO-ELF

Author: Julien Legay

Repository:
https://github.com/julienlgy/PS5-SELF-TO-ELF

Reviewed revision:
b5f05a28299db5eab7f6b95f6cbdc5a702831d7f

## Licensing and Attribution

All original developers retain their respective rights to their work.

The reviewed IDA PS5 ELF plugin revision does not contain a
repository-wide license file.

Igor Skochinsky's gcc_extab.py contains a permissive license notice
that applies to that implementation.

The reviewed PS5-SELF-TO-ELF README declares the MIT License, although
the referenced LICENSE file is absent from the reviewed revision.

The revisions listed above identify the upstream sources reviewed
for attribution. They do not necessarily identify the exact revisions
originally consulted during development.

Attribution does not constitute permission to redistribute third-party
source code or override applicable copyright and licensing terms.

NightFyre Frameworks claims credit solely for adaptation.

Additional credit is extended to the wider PlayStation reverse-engineering
community and all researchers whose published work contributed to the
development of these tools.
