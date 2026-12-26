# Gas of the same unoptimised build that was deployed on Sepolia, measured on the local py-evm test chain.
# Run from the folder that holds sepolia_delay.py and ConsentRevocation.sol.
import csv, sys
sys.path.insert(0, '.')
import sepolia_delay as s
from web3 import Web3, EthereumTesterProvider
abi, binc = s.compile_contract()
w3 = Web3(EthereumTesterProvider()); a = w3.eth.accounts[0]
C = w3.eth.contract(abi=abi, bytecode=binc)
r = w3.eth.wait_for_transaction_receipt(C.constructor(5).transact({'from': a, 'gas': 30000000}))
rows = [('deploy', r.gasUsed)]
c = w3.eth.contract(address=r.contractAddress, abi=abi)
for i in range(30):
    for name in ('grantConsent', 'revokeConsent'):
        g = w3.eth.wait_for_transaction_receipt(getattr(c.functions, name)().transact({'from': a, 'gas': 1000000})).gasUsed
        rows.append((name, g))
with open('local_gas_same_build.csv', 'w', newline='') as f:
    w = csv.writer(f); w.writerow(['op', 'gas']); w.writerows(rows)
for op in ('deploy', 'grantConsent', 'revokeConsent'):
    v = [g for o, g in rows if o == op]; print(op, min(v), max(v), len(v))
