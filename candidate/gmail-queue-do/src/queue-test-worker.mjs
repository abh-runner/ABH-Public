// Test-only entrypoint: exports the queue class for the local Workers Vitest runtime.
// This entrypoint is not used by the Gmail Worker and must never be deployed.
export { GmailCommandQueueDurableObject } from "./gmail_command_queue_do.mjs";

export default {
  async fetch() {
    return new Response("Not found", { status: 404 });
  },
};
