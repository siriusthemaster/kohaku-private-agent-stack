import { fileURLToPath } from "node:url";
import { runE2E, startAnvil } from "./e2e.ts";

const root = fileURLToPath(new URL("../..", import.meta.url)).replace(/\/$/, "");
const port = 18546;
const anvil = await startAnvil(port);
try {
  const r = await runE2E({ root, port, log: true });
  console.log(
    JSON.stringify(
      {
        firstStatus: r.firstStatus,
        stealthAddress: r.stealthAddress,
        pirRecovered: r.pirRecovered,
        pirRecords: r.pirRecords,
        stealthCode: r.stealthCode,
        treasuryBalanceEth: Number(r.treasuryBalance) / 1e18,
        stealthBalanceAfter: r.stealthBalanceAfter.toString(),
        finalStatus: r.finalStatus,
        replayStatus: r.replayStatus,
        gas: { payNative: r.gas.payNative!.toString(), sweep7702: r.gas.sweep7702!.toString() },
      },
      null,
      2,
    ),
  );
} finally {
  anvil.kill();
}
