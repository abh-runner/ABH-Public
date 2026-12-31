import test from "node:test";
import assert from "node:assert/strict";
import { signLeasedCommand, verifyLeasedCommand, signAcknowledgement, verifyAcknowledgement, signBatchResponse, verifyBatchResponse, QUEUE_PROTOCOL_LIMITS } from "../src/queue-contract.mjs";

const SECRET = "local-test-secret-that-is-at-least-32-bytes";
const NOW = 1_800_000_000_000;
const commandFields = { commandId:"command_123456789012", clientId:"project-gmail-bridge", action:"PING", payload:{}, leaseId:"lease_123456789012", leaseExpiresAtMs:NOW+60_000, attempt:1, issuedAtMs:NOW };
const ackFields = { ackId:"acknowledgement_1234", commandId:commandFields.commandId, leaseId:commandFields.leaseId, clientId:"project-gmail-bridge", status:"completed", issuedAtMs:NOW, result:{code:"OK"} };

test("verifies signed leased command and returns bound lease identity", () => {
  const signed = signLeasedCommand(commandFields, SECRET);
  const result = verifyLeasedCommand(signed, { secret:SECRET, nowMs:NOW });
  assert.equal(result.commandId, commandFields.commandId);
  assert.equal(result.leaseId, commandFields.leaseId);
});

test("rejects command tampering, wrong client, expired lease and excessive attempts", () => {
  const signed = signLeasedCommand(commandFields, SECRET);
  assert.throws(() => verifyLeasedCommand({...signed, leaseId:"lease_other_123456"}, {secret:SECRET,nowMs:NOW}), {code:"QUEUE_SIGNATURE_INVALID"});
  assert.throws(() => verifyLeasedCommand(signLeasedCommand({...commandFields,clientId:"other-client"},SECRET), {secret:SECRET,nowMs:NOW}), {code:"QUEUE_COMMAND_IDENTITY_INVALID"});
  assert.throws(() => verifyLeasedCommand(signLeasedCommand({...commandFields,leaseExpiresAtMs:NOW},SECRET), {secret:SECRET,nowMs:NOW}), {code:"QUEUE_LEASE_INVALID"});
  assert.throws(() => verifyLeasedCommand(signLeasedCommand({...commandFields,attempt:6},SECRET), {secret:SECRET,nowMs:NOW}), {code:"QUEUE_ATTEMPT_INVALID"});
});

test("rejects unsupported actions and oversized command payloads", () => {
  assert.throws(() => verifyLeasedCommand(signLeasedCommand({...commandFields,action:"SEND"},SECRET), {secret:SECRET,nowMs:NOW}), {code:"QUEUE_COMMAND_IDENTITY_INVALID"});
  assert.throws(() => verifyLeasedCommand(signLeasedCommand({...commandFields,payload:{data:"x".repeat(17000)}},SECRET), {secret:SECRET,nowMs:NOW}), {code:"QUEUE_PAYLOAD_INVALID"});
});

test("accepts an authenticated acknowledgement and delegates idempotency atomically", async () => {
  const seen = new Map();
  const store = { async record(entry) {
    const prior = seen.get(entry.ackId);
    if (prior && prior !== entry.fingerprint) return {kind:"conflict"};
    if (prior) return {kind:"duplicate"};
    seen.set(entry.ackId, entry.fingerprint);
    return {kind:"accepted"};
  }};
  const signed = signAcknowledgement(ackFields, SECRET);
  assert.equal((await verifyAcknowledgement(signed,{secret:SECRET,nowMs:NOW,idempotencyStore:store})).kind,"accepted");
  assert.equal((await verifyAcknowledgement(signed,{secret:SECRET,nowMs:NOW,idempotencyStore:store})).kind,"duplicate");
});

test("rejects conflicting, malformed and stale acknowledgements", async () => {
  const store = { async record() { return {kind:"conflict"}; }};
  const signed = signAcknowledgement(ackFields, SECRET);
  await assert.rejects(verifyAcknowledgement(signed,{secret:SECRET,nowMs:NOW,idempotencyStore:store}), {code:"QUEUE_ACK_CONFLICT"});
  await assert.rejects(verifyAcknowledgement(signAcknowledgement({...ackFields,status:"unknown"},SECRET),{secret:SECRET,nowMs:NOW,idempotencyStore:store}), {code:"QUEUE_ACK_IDENTITY_INVALID"});
  await assert.rejects(verifyAcknowledgement(signed,{secret:SECRET,nowMs:NOW+121000,idempotencyStore:store}), {code:"QUEUE_ACK_TIME_INVALID"});
  assert.equal(QUEUE_PROTOCOL_LIMITS.maxBatch,5);
});


test("verifies signed bounded batch responses and binds them to the poll request", () => {
  const commands = [commandFields, { ...commandFields,
    commandId:"command_223456789012", leaseId:"lease_223456789012", action:"READ_METADATA", payload:{maxResults:5}
  }].map(fields => signLeasedCommand(fields, SECRET));
  const response = signBatchResponse({
    requestId:"request_123456789012",
    clientId:"project-gmail-bridge",
    issuedAtMs:NOW,
    commands,
  }, SECRET);
  const verified = verifyBatchResponse(response, {
    secret:SECRET, nowMs:NOW, expectedRequestId:"request_123456789012",
  });
  assert.equal(verified.commands.length, 2);
  assert.equal(verified.commands[1].action, "READ_METADATA");
  assert.throws(() => verifyBatchResponse(response, {
    secret:SECRET, nowMs:NOW, expectedRequestId:"request_999999999999",
  }), {code:"QUEUE_BATCH_PEER_INVALID"});
});

test("rejects batch tampering, duplicate commands, and batches over the limit", () => {
  const command = signLeasedCommand(commandFields, SECRET);
  const response = signBatchResponse({
    requestId:"request_123456789012", clientId:"project-gmail-bridge",
    issuedAtMs:NOW, commands:[command],
  }, SECRET);
  assert.throws(() => verifyBatchResponse({...response, commands:[]}, {
    secret:SECRET, nowMs:NOW,
  }), {code:"QUEUE_SIGNATURE_INVALID"});
  const duplicate = signBatchResponse({
    requestId:"request_123456789012", clientId:"project-gmail-bridge",
    issuedAtMs:NOW, commands:[command, command],
  }, SECRET);
  assert.throws(() => verifyBatchResponse(duplicate, {
    secret:SECRET, nowMs:NOW,
  }), {code:"QUEUE_BATCH_DUPLICATE_COMMAND"});
  const tooMany = signBatchResponse({
    requestId:"request_123456789012", clientId:"project-gmail-bridge",
    issuedAtMs:NOW, commands:Array.from({length:6}, (_, i) =>
      signLeasedCommand({...commandFields, commandId:"command_"+String(i).padStart(12,"0"),
        leaseId:"lease_"+String(i).padStart(12,"0000")}, SECRET)),
  }, SECRET);
  assert.throws(() => verifyBatchResponse(tooMany, {
    secret:SECRET, nowMs:NOW,
  }), {code:"QUEUE_BATCH_SIZE_INVALID"});
});


test("matches the Apps Script command and batch HMAC golden vector", () => {
  const secret = "golden-vector-secret-at-least-32-bytes-long";
  const command = signLeasedCommand({
    commandId:"command_123456789012",
    clientId:"project-gmail-bridge",
    action:"PING",
    payload:{},
    leaseId:"lease_123456789012",
    leaseExpiresAtMs:1_800_000_060_000,
    attempt:1,
    issuedAtMs:1_800_000_000_000,
  }, secret);
  assert.equal(command.signature, "Qp5r_wXBkiUxEIySRsuEdlZSzekBVbWI_o_Ew8PiQ-Y");
  const response = signBatchResponse({
    requestId:"request_123456789012",
    clientId:"project-gmail-bridge",
    issuedAtMs:1_800_000_000_000,
    commands:[command],
  }, secret);
  assert.equal(response.signature, "rjttHj01NLwaJBLjl4JBVavePZKRlwCdkkxB_bPV8o4");
});


test("matches the Apps Script acknowledgement HMAC golden vector", () => {
  const ack = signAcknowledgement({
    ackId:"acknowledgement_1234",
    commandId:"command_123456789012",
    leaseId:"lease_123456789012",
    clientId:"project-gmail-bridge",
    status:"completed",
    issuedAtMs:1_800_000_000_000,
    result:{code:"OK"},
  }, "golden-vector-secret-at-least-32-bytes-long");
  assert.equal(ack.signature, "L0_PFxteFb4HgOTX3UZNhAGpfIxy8hRI6N8yQbO06vs");
});
