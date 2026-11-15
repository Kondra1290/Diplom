import { createAuditReceiver } from "./audit-receiver/server.mjs";

const receiver = await createAuditReceiver();

receiver.server.listen(receiver.port, receiver.host, () => {
  process.stdout.write(
    `Audit checkpoint receiver is listening on https://${receiver.host}:${receiver.port}\n`,
  );
});

const shutdown = async () => {
  try {
    await receiver.close();
    process.exit(0);
  } catch {
    process.exit(1);
  }
};

process.once("SIGINT", () => void shutdown());
process.once("SIGTERM", () => void shutdown());
