"""Confirmation-delay measurement on a public testnet (Sepolia). Run in Colab.
Secret: SEPOLIA_RPC (an HTTPS endpoint). The throw-away key is read from /content/.k (made in Colab) or from a SEPOLIA_KEY secret.
Never paste the key into a cell. Output: sepolia_delay.csv, plus a summary line to quote in the paper."""
import time, json, csv, statistics as st, sys
from web3 import Web3
import solcx

def get_conn(dry=False):
    if dry:                                            # local dry run on eth-tester, no network
        from web3.providers.eth_tester import EthereumTesterProvider
        w3 = Web3(EthereumTesterProvider()); acct = w3.eth.accounts[0]
        return w3, acct, None
    import os
    rpc = os.environ.get('SEPOLIA_RPC')
    if not rpc:
        from google.colab import userdata; rpc = userdata.get('SEPOLIA_RPC')
    w3 = Web3(Web3.HTTPProvider(rpc))
    key = open('/content/.k').read().strip() if os.path.exists('/content/.k') else os.environ['SEPOLIA_KEY']
    if not key.startswith('0x'): key = '0x' + key
    acct = w3.eth.account.from_key(key).address
    print('sender', acct, 'balance ETH', w3.from_wei(w3.eth.get_balance(acct), 'ether'))
    assert w3.eth.chain_id == 11155111, 'not Sepolia'
    return w3, acct, key

def compile_contract(path='ConsentRevocation.sol'):
    solcx.install_solc('0.8.20')
    out = solcx.compile_files([path], output_values=['abi', 'bin'], solc_version='0.8.20')
    k = [k for k in out if k.endswith(':ConsentRevocation')][0]
    return out[k]['abi'], out[k]['bin']

def send(w3, acct, key, fn, dry, gas=None):
    tx = fn.build_transaction({'from': acct, 'nonce': w3.eth.get_transaction_count(acct, 'pending'), 'gas': 1})
    tx.pop('gas')                                      # let the node estimate; a gas value here would cap the estimate
    if not dry:
        base = w3.eth.get_block('latest')['baseFeePerGas']; tip = w3.to_wei(0.2, 'gwei')
        tx['maxPriorityFeePerGas'] = tip; tx['maxFeePerGas'] = 2 * base + tip
    est = w3.eth.estimate_gas(tx)
    tx['gas'] = int(est * 1.3)
    print('gas estimate', est, 'limit', tx['gas'])
    if not dry:
        h = w3.eth.send_raw_transaction(w3.eth.account.sign_transaction(tx, key).raw_transaction)
    else:
        h = w3.eth.send_transaction(tx)
    t0 = time.time()                                   # clock starts when the node accepts the transaction
    r = w3.eth.wait_for_transaction_receipt(h, timeout=300, poll_latency=0.5)
    print('status', r.status, 'gasUsed', r.gasUsed, 'block', r.blockNumber)
    assert r.status == 1, 'transaction failed'
    return r, time.time() - t0

def retry(f, tries=40, wait=1.0):
    for k in range(tries):
        try: return f()
        except Exception as e:
            if k == tries - 1: raise
            time.sleep(wait)

def run_loop(w3, acct, key, c, n, dry, gap_s):
    rows = []
    f = open('sepolia_delay.csv', 'w', newline='')
    w = csv.DictWriter(f, fieldnames=['i', 'op', 'confirm_s', 'visible_extra_s', 'block', 'gas']); w.writeheader()
    try:                                               # a grant reverts when consent is already active: then start with a revoke
        c.functions.grantConsent().estimate_gas({'from': acct}); order = ('grant', 'revoke')
    except Exception:
        order = ('revoke', 'grant')
    print('order', order)
    for i in range(n):
        for name in order:
            fn = c.functions.grantConsent() if name == 'grant' else c.functions.revokeConsent()
            before = retry(lambda: c.functions.currentVersion(acct).call())
            r, t_conf = send(w3, acct, key, fn, dry)
            t1 = time.time()                           # until a read through the node shows the new version
            while retry(lambda: c.functions.currentVersion(acct).call()) <= before: time.sleep(0.2)
            t_vis = time.time() - t1
            row = dict(i=i, op=name, confirm_s=round(t_conf, 2), visible_extra_s=round(t_vis, 2), block=r.blockNumber, gas=r.gasUsed)
            rows.append(row); w.writerow(row); f.flush()
            time.sleep(0 if dry else gap_s)
    f.close()
    v = sorted(x['confirm_s'] + x['visible_extra_s'] for x in rows if x['op'] == 'revoke')
    print(f'revoke: n={len(v)} median={st.median(v):.1f}s p95={v[int(0.95*(len(v)-1))]:.1f}s max={max(v):.1f}s')
    return rows

def main(n=30, dry=False, gap_s=5, contract=None):
    w3, acct, key = get_conn(dry)
    abi, binc = compile_contract()
    C = w3.eth.contract(abi=abi, bytecode=binc)
    if contract:                                       # reuse a contract that is already deployed (saves about 0.017 ETH)
        addr = Web3.to_checksum_address(contract)
    else:
        r, _ = send(w3, acct, key, C.constructor(5), dry)
        addr = r.contractAddress
    print('contract', addr)
    retry(lambda: len(w3.eth.get_code(addr)) > 0 or (_ for _ in ()).throw(RuntimeError('no code yet')))
    c = w3.eth.contract(address=addr, abi=abi)
    return run_loop(w3, acct, key, c, n, dry, gap_s)

if __name__ == '__main__':
    args = [a for a in sys.argv[1:] if not a.startswith('--')]
    main(n=int(args[0]) if args else 30, dry='--dry' in sys.argv, contract=args[1] if len(args) > 1 else None)
