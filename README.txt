Frozen package v2: consent revocation study (bounded staleness, head-to-head comparison, Sepolia run)
All code is inline in Healthcare_Consent_Revocation_Q1_executed.ipynb; code/ holds the same source for review.
Executed once, top to bottom, no cell errors. Seeds 1 to 10. solc 0.8.20, web3.py with py-evm test chain.
audit_x.py needs sim2.py; signed_x.py needs audit_x.py; evm3.py needs evm.py and evm2.py; compare_x.py needs sim2.py.

What is new since v1
- Policy P4N (lease plus pushed notifications): sim2.py, notebook cells for E1, E2N, E3, headline.
- DGAC-style and TrustDS-style comparators (our simplified readings, not the authors' code): compare_x.py, run_compare.py, outputs/E5_compare.csv and E5_compare_raw.csv, Table 13 and Figure 13 of the manuscript.
- Sepolia run: code/sepolia_delay.py (run in Colab with a throwaway account; the key is never stored in the repository), data/sepolia_delay.csv (60 transactions), outputs/sepolia_summary.csv, Table 14 and Figure 14.
- Contract deployed on Sepolia: 0x6a62D6e3dA2028754c2f2E7d965C2D02C92a7007 (unoptimised build of code/ConsentRevocation.sol).
- code/local_gas_same_build.py and outputs/local_gas_same_build.csv: gas of that same build on the local chain, used in Table 14.
- code/paper_figures_13_14.py redraws the two new manuscript figures from the CSV files.

Notes
- Table 11 of the manuscript (gas, local chain) uses the optimiser build, as in v1. The Sepolia build is unoptimised, so compare it with outputs/local_gas_same_build.csv, not with Table 11.
- Gas on Sepolia was higher than on the local chain for the same build. The cause was not identified.
- Sepolia times include the delay of a public RPC endpoint and will not repeat exactly.
- Revision note from v1: the signed-receipt experiment first misclassified every EP as honest (missing kind field). Fixed and rerun.
- Figures in outputs/figures: fig1 to fig8 as in v1; fig9_comparison and fig10_sepolia are the notebook's own versions; paper_fig13 and paper_fig14 are the versions used in the manuscript.
