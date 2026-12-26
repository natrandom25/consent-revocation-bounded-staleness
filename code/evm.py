
import solcx, json, random
from web3 import Web3, EthereumTesterProvider
from web3.exceptions import ContractLogicError

def deploy(lease_blocks=5, src=None):
    w3 = Web3(EthereumTesterProvider()); tester = w3.provider.ethereum_tester
    out = solcx.compile_source(src, output_values=['abi', 'bin'], solc_version='0.8.20', optimize=True, optimize_runs=200)
    _, iface = out.popitem()
    C = w3.eth.contract(abi=iface['abi'], bytecode=iface['bin'])
    acc = w3.eth.accounts
    h = C.constructor(lease_blocks).transact({'from': acc[0]})
    r = w3.eth.wait_for_transaction_receipt(h)
    c = w3.eth.contract(address=r.contractAddress, abi=iface['abi'])
    return w3, tester, c, acc, r.gasUsed

def send(w3, fn, who):
    r = w3.eth.wait_for_transaction_receipt(fn.transact({'from': who}))
    return r

def merkle(leaves):
    # sorted-pair keccak tree, odd node promoted unchanged; returns (root, proofs)
    level = [bytes(l) for l in leaves]; idx = list(range(len(level)))
    proofs = [[] for _ in leaves]; pos = list(range(len(leaves)))
    def hp(a, b): return Web3.keccak(a + b) if a < b else Web3.keccak(b + a)
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            if i + 1 < len(level):
                nxt.append(hp(level[i], level[i + 1]))
                for k, pk in enumerate(pos):
                    if pk == i: proofs[k].append(level[i + 1])
                    elif pk == i + 1: proofs[k].append(level[i])
            else:
                nxt.append(level[i])
        pos = [pk // 2 for pk in pos]; level = nxt
    return level[0], proofs
