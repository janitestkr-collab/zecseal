import {
  BSC_CONTRACTS,
  BSC_ISSUANCE_ORIGINS,
  BSC_RECHECK_ORIGINS,
  PUBLIC_ORCHARD_UA,
  PUBLIC_SAMPLE_BSC_ACCOUNT,
  PUBLIC_SAMPLE_WBNB_WEI,
  bytesToHex,
  callBscJsonRpcBatch,
  computeBscQuote,
  equalBytes,
  fetchBscAtBlock,
  fetchBscForIssuance,
  fetchZcashForIssuance,
  formatTokenUnitsExact,
  formatZatoshiToZec,
  issueReceipt,
  verifyBscHistorical,
  verifyReceiptLocal,
  verifyZcashHistorical,
} from '../.test-dist/core/index.js';

const PANCAKE_ROUTER = '0x10ed43c718714eb63d5aa57b78b54704e256024e';

function encodeGetAmountsInCalldata(amountOutWei) {
  // getAmountsIn(uint256 amountOut, address[] path) selector = 0x1f00ca74
  const amtHex = amountOutWei.toString(16).padStart(64, '0');
  const offsetHex = (64).toString(16).padStart(64, '0');
  const lenHex = (2).toString(16).padStart(64, '0');
  const path0 = BSC_CONTRACTS.zec.slice(2).padStart(64, '0');
  const path1 = BSC_CONTRACTS.wbnb.slice(2).padStart(64, '0');
  return `0x1f00ca74${amtHex}${offsetHex}${lenHex}${path0}${path1}`;
}

async function main() {
  const startedAt = new Date().toISOString();
  console.log(`=== ZecSeal Live Read-Only Mainnet Smoke (${startedAt}) ===`);

  // 1. Live Zcash issuance consensus (zjs.zec.rocks + zcashwebrpc.deltarpc.com)
  const zRes = await fetchZcashForIssuance();
  if (zRes.status !== 'ok') {
    throw new Error(`Zcash issuance consensus failed: ${zRes.status} (${zRes.reason})`);
  }
  console.log(
    `[PASS] Zcash x2 consensus: height=${zRes.zData.height} hash=${bytesToHex(zRes.zData.hash)} time=${zRes.zData.time} origins=${zRes.origins.join(', ')}`
  );

  // 2. Live BSC issuance consensus (dataseed + PublicNode)
  const bRes = await fetchBscForIssuance({ origins: BSC_ISSUANCE_ORIGINS });
  if (bRes.status !== 'ok') {
    throw new Error(`BSC issuance consensus failed: ${bRes.status} (${bRes.reason})`);
  }
  console.log(
    `[PASS] BSC x2 issuance consensus: block=${bRes.bData.blockNumber} hash=0x${bytesToHex(bRes.bData.blockHash)} supply=${formatTokenUnitsExact(bRes.bData.totalSupply, 18)} ZEC origins=${bRes.origins.join(', ')}`
  );

  // 3. Third BSC host (PancakeSwap RPC) at exact same block
  const bThird = await fetchBscAtBlock('https://bscrpc.pancakeswap.finance', bRes.bData.blockNumber);
  if (!equalBytes(bThird.bBytes, bRes.bBytes)) {
    throw new Error('Third BSC host (bscrpc.pancakeswap.finance) diverged from issuance pair');
  }
  console.log('[PASS] BSC 3rd host (bscrpc.pancakeswap.finance) matched 232B snapshot identically');

  // 4. Exact BigInt quote & PancakeSwap V2 Router getAmountsIn cross-check (public sample w=10^15 ONLY)
  const quote = computeBscQuote(bRes.bData, PUBLIC_SAMPLE_WBNB_WEI);
  if (!quote.ok) {
    throw new Error(`Quote failed: ${quote.reason}`);
  }
  const tag = '0x' + bRes.bData.blockNumber.toString(16);
  const routerMap = await callBscJsonRpcBatch('https://bsc-rpc.publicnode.com', [
    {
      jsonrpc: '2.0',
      id: 99,
      method: 'eth_call',
      params: [{ to: PANCAKE_ROUTER, data: encodeGetAmountsInCalldata(PUBLIC_SAMPLE_WBNB_WEI) }, tag],
    },
  ]);
  const routerRaw = String(routerMap.get(99)).slice(2);
  // ABI uint256[]: offset(0), len(1), amounts[0](2), amounts[1](3)
  const routerAmountIn = BigInt('0x' + routerRaw.slice(128, 192));
  if (routerAmountIn !== quote.pPegUnits) {
    throw new Error(`Router p mismatch: local=${quote.pPegUnits} vs router=${routerAmountIn}`);
  }
  console.log(
    `[PASS] Local BigInt quote matches PancakeSwap V2 Router at block ${bRes.bData.blockNumber}: p=${quote.pPegUnits} z=${quote.zZatoshi} zat (${formatZatoshiToZec(quote.zZatoshi)} ZEC, ${quote.usdReference} ref)`
  );

  // 5. Issue sample receipt + dual Noir SDK/noble local verification + historical recheck
  const issued = issueReceipt({
    mode: 'sample',
    ua: PUBLIC_ORCHARD_UA,
    bscAccount: PUBLIC_SAMPLE_BSC_ACCOUNT,
    wWei: PUBLIC_SAMPLE_WBNB_WEI,
    zData: zRes.zData,
    bData: bRes.bData,
  });
  const localCheck = verifyReceiptLocal(issued.receiptJson);
  if (!localCheck.ok || !localCheck.parsed) {
    throw new Error(`Local dual verification failed: ${localCheck.errorMessage}`);
  }
  console.log(`[PASS] Sample receipt issued & dual-verified (Noir SDK + noble): M=${issued.mB64}`);

  // 6. Historical recheck on both chains (Zcash x2 + BSC PublicNode/PancakeSwap)
  const [zHist, bHist] = await Promise.all([
    verifyZcashHistorical(localCheck.parsed.zBytes, localCheck.parsed.zData.height),
    verifyBscHistorical(localCheck.parsed.bBytes, localCheck.parsed.bData.blockNumber, {
      origins: BSC_RECHECK_ORIGINS,
    }),
  ]);
  if (zHist.status !== 'ok') throw new Error(`Zcash historical recheck failed: ${zHist.status}`);
  if (bHist.status !== 'ok') throw new Error(`BSC historical recheck failed: ${bHist.status}`);
  console.log('[PASS] Historical recheck confirmed identically on Zcash x2 and BSC x2 (PublicNode + PancakeSwap)');
  console.log('=== LIVE SMOKE: ALL CHECKS PASSED ===');
}

main().catch((err) => {
  console.error('LIVE SMOKE FAILED:', err);
  process.exit(1);
});
