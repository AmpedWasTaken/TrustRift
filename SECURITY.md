# Security and responsible research

Read-only local Windows COM and service configuration inventory, current-process token information and offline snapshot comparison are the only implemented operations. No privileged COM service is activated, no kernel vulnerability is exploited, no remote host is targeted and no security token or ACL is changed.

Real host inventories can disclose software/service configurations. Keep them private; the evidence directory is excluded from Git. The included fixture is clearly synthetic.

A priority score is not CVSS. A LocalSystem COM service is not inherently a misconfiguration. No novel CVE or functional attack chain has been found or demonstrated. Any new security vulnerability should be privately reproduced and reported through coordinated disclosure before publishing details.
