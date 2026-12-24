Frozen package: consent revocation study
All code is inline in Healthcare_Consent_Revocation_Q1_executed.ipynb; code/ holds the same source for review.
Executed once, top to bottom, no cell errors. Seeds 1 to 10. solc 0.8.20, web3.py with py-evm test chain.
audit_x.py needs sim2.py; signed_x.py needs audit_x.py; evm3.py needs evm.py and evm2.py.
Revision note: the signed-receipt experiment first misclassified every EP as honest (missing kind field). Fixed; framing by alteration is 1,970 of 2,000 unsigned.
