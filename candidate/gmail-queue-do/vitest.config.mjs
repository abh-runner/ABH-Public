import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [
    cloudflareTest({
      wrangler: { configPath: "./wrangler.test.jsonc" },
    }),
  ],
  test: {
    include: ["tests/gmail_command_queue_do.test.mjs", "tests/gmail_bridge_auth.test.mjs", "tests/gmail_private_bridge_service.test.mjs", "tests/gmail_private_worker_routes.test.mjs", "tests/gmail_private_worker_queue_integration.test.mjs"],
    testTimeout: 10_000,
  },
});
