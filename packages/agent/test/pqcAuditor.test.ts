import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it, vi } from "vitest";
import { createServer } from "@qorechain/mcp";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { Severity, VulnerabilityClass } from "@sealtriage/shared";
import {
  encodeAbiParameters,
  encodeFunctionResult,
  getAddress,
  parseEther,
  toFunctionSelector,
  type PublicClient,
} from "viem";
import { loadArtifact } from "../src/config.js";
import { DianaClient, QORE_PQC_4TUPLE_ABI } from "../src/chain/diana.js";
import { QoreMcpClient } from "../src/scanner/mcpClient.js";
import {
  PqcAuditor,
  analyzeBytecodeForPqcPrecompiles,
} from "../src/scanner/pqcAuditor.js";

const TARGET_ADDR = getAddress("0x1111111111111111111111111111111111111111");
const OWNER_ADDR = getAddress("0x2222222222222222222222222222222222222222");
const OWNER_SELECTOR = toFunctionSelector("owner()");
const PQC_KEY_STATUS_SELECTOR = toFunctionSelector("pqcKeyStatus(address)");

function makeMockPublicClient(opts: {
  code?: `0x${string}` | undefined;
  ownerAddress?: `0x${string}` | null;
  pqcKeyStatus?: {
    registered: boolean;
    algorithmId: number;
    possessionProven: boolean;
    pubkeyHex: `0x${string}`;
  };
}): PublicClient {
  const { code = "0x", ownerAddress = null, pqcKeyStatus } = opts;
  return {
    getCode: vi.fn(async () => code),
    call: vi.fn(async ({ to, data }: { to?: `0x${string}`; data?: `0x${string}` }) => {
      if (
        to &&
        to.toLowerCase() === "0x0000000000000000000000000000000000000a02" &&
        data?.toLowerCase().startsWith(PQC_KEY_STATUS_SELECTOR.toLowerCase()) &&
        pqcKeyStatus
      ) {
        const encoded = encodeFunctionResult({
          abi: QORE_PQC_4TUPLE_ABI,
          functionName: "pqcKeyStatus",
          result: [
            pqcKeyStatus.registered,
            pqcKeyStatus.algorithmId,
            pqcKeyStatus.possessionProven,
            pqcKeyStatus.pubkeyHex,
          ],
        });
        return { data: encoded };
      }
      if (
        ownerAddress &&
        data?.toLowerCase().startsWith(OWNER_SELECTOR.toLowerCase())
      ) {
        return {
          data: encodeAbiParameters([{ type: "address" }], [ownerAddress]),
        };
      }
      return { data: undefined };
    }),
    readContract: vi.fn(async ({ functionName }: { functionName: string }) => {
      if (functionName === "pqcKeyStatus" && pqcKeyStatus) {
        return [
          pqcKeyStatus.registered,
          pqcKeyStatus.algorithmId,
          pqcKeyStatus.possessionProven,
          pqcKeyStatus.pubkeyHex,
        ];
      }
      throw new Error(`Unexpected readContract: ${functionName}`);
    }),
  } as unknown as PublicClient;
}

function makeRestFetch(opts: {
  evmWindow?: Record<string, unknown>;
  evmWindowStatus?: number;
}): typeof fetch {
  return (async (input: RequestInfo | URL) => {
    const url = typeof input === "string" ? input : input.toString();
    if (url.includes("/qorechain/pqc/v1/evm_window/")) {
      const status = opts.evmWindowStatus ?? 200;
      return new Response(JSON.stringify(opts.evmWindow ?? { found: false }), {
        status,
        headers: { "content-type": "application/json" },
      });
    }
    return new Response(JSON.stringify({}), {
      status: 404,
      headers: { "content-type": "application/json" },
    });
  }) as typeof fetch;
}

describe("analyzeBytecodeForPqcPrecompiles", () => {
  it("flags MISSING_PQC_PRECOMPILE on real compiled VulnerableDemoVault bytecode", async () => {
    const demoArtifact = loadArtifact("VulnerableDemoVault");
    const analysis = analyzeBytecodeForPqcPrecompiles(demoArtifact.deployedBytecode);

    expect(analysis.hasPqcVerifyCall).toBe(false);
    expect(analysis.hasPqcKeyStatusCall).toBe(false);

    const diana = new DianaClient({
      cosmosRest: "https://api-testnet.qore.host",
      evmRpc: "https://evm-testnet.qore.host",
      publicClient: makeMockPublicClient({
        code: demoArtifact.deployedBytecode,
        ownerAddress: OWNER_ADDR,
        pqcKeyStatus: {
          registered: true,
          algorithmId: 1,
          possessionProven: true,
          pubkeyHex: "0x1234",
        },
      }),
      fetchFn: makeRestFetch({ evmWindow: { found: false } }),
    });
    const mcpClient = new QoreMcpClient({ dianaClient: diana, disableMcp: true });
    const auditor = new PqcAuditor(diana, mcpClient);
    const result = await auditor.auditContract(TARGET_ADDR);

    expect(result.isContract).toBe(true);
    expect(result.bytecodeBytes).toBeGreaterThan(0);
    expect(result.hasPqcVerifyCall).toBe(false);
    expect(result.hasPqcKeyStatusCall).toBe(false);
    expect(result.findings.map((f) => f.vulnClass)).toEqual([
      VulnerabilityClass.MISSING_PQC_PRECOMPILE,
    ]);
    expect(result.maxAllowedSeverity).toBe(Severity.High);
    expect(result.recommendedPayoutWei).toBe(parseEther("0.7").toString());
    expect(result.telemetrySource).toBe("rpc-fallback");
  });

  it("passes clean (no MISSING_PQC_PRECOMPILE) on real compiled SealBountyVault bytecode", async () => {
    const vaultArtifact = loadArtifact("SealBountyVault");
    const analysis = analyzeBytecodeForPqcPrecompiles(vaultArtifact.deployedBytecode);

    expect(analysis.hasPqcVerifyCall).toBe(true);
    expect(analysis.hasPqcKeyStatusCall).toBe(true);

    const diana = new DianaClient({
      cosmosRest: "https://api-testnet.qore.host",
      evmRpc: "https://evm-testnet.qore.host",
      publicClient: makeMockPublicClient({
        code: vaultArtifact.deployedBytecode,
        ownerAddress: OWNER_ADDR,
        pqcKeyStatus: {
          registered: true,
          algorithmId: 1,
          possessionProven: true,
          pubkeyHex: "0xabcd",
        },
      }),
      fetchFn: makeRestFetch({
        evmWindow: {
          found: true,
          live: true,
          opened_height: "100",
          expiry_height: "5100",
          max_txs: "25",
          used_txs: "1",
          remaining_txs: "24",
          max_value: "3000000",
          used_value: "0",
          remaining_value: "3000000",
          remaining_blocks: "5000",
          native_only: false,
          allowed_targets: [TARGET_ADDR],
        },
      }),
    });
    const mcpClient = new QoreMcpClient({ dianaClient: diana, disableMcp: true });
    const auditor = new PqcAuditor(diana, mcpClient);
    const result = await auditor.auditContract(TARGET_ADDR);

    expect(result.isContract).toBe(true);
    expect(result.hasPqcVerifyCall).toBe(true);
    expect(result.hasPqcKeyStatusCall).toBe(true);
    expect(result.findings).toEqual([]);
    expect(result.riskScore).toBe(0);
    expect(result.maxAllowedSeverity).toBeNull();
    expect(result.recommendedPayoutWei).toBe("0");
  });

  it("does NOT falsely mark hasPqcVerifyCall=true when 0a01 appears only inside non-call data without STATICCALL (0xfa)", () => {
    // Case 1: 0a01 embedded inside PUSH32 arbitrary data followed immediately by STATICCALL
    const push32DataThenStaticcall = `0x7f${"00".repeat(10)}0a01${"deadbeef".repeat(5)}fa00` as `0x${string}`;
    expect(analyzeBytecodeForPqcPrecompiles(push32DataThenStaticcall)).toEqual({
      hasPqcVerifyCall: false,
      hasPqcKeyStatusCall: false,
    });

    // Case 2: PUSH2 0x0a01 followed by POP and STOP (no STATICCALL/CALL)
    const push2WithoutCall = "0x610a015000" as `0x${string}`;
    expect(analyzeBytecodeForPqcPrecompiles(push2WithoutCall)).toEqual({
      hasPqcVerifyCall: false,
      hasPqcKeyStatusCall: false,
    });

    // Case 3: 61 0a 01 fa buried inside trailing Solidity CBOR metadata (ipfs marker)
    const metadataPayload = "a2646970667358221220610a01fa0000000000000000000000000000000000000000000000000000000064736f6c6343000818";
    const metaByteLen = (metadataPayload.length / 2).toString(16).padStart(4, "0");
    const codeWithMetadataOnly = `0x608060405200${metadataPayload}${metaByteLen}` as `0x${string}`;
    expect(analyzeBytecodeForPqcPrecompiles(codeWithMetadataOnly)).toEqual({
      hasPqcVerifyCall: false,
      hasPqcKeyStatusCall: false,
    });

    // Case 4: solc ~0x0a01 + x == 0 comparison trick before calling 0x0a02 ONLY
    // PUSH2 0x0a01; NOT; ADD; PUSH2 0x0a02; GAS; STATICCALL; STOP
    const onlyKeyStatusViaNotTrick = "0x610a011901610a025afa00" as `0x${string}`;
    expect(analyzeBytecodeForPqcPrecompiles(onlyKeyStatusViaNotTrick)).toEqual({
      hasPqcVerifyCall: false,
      hasPqcKeyStatusCall: true,
    });
  });
});

describe("PqcAuditor contract & protocol checks", () => {
  it("returns isContract=false and zero findings for an EOA (bytecode 0x)", async () => {
    const diana = new DianaClient({
      cosmosRest: "https://api-testnet.qore.host",
      evmRpc: "https://evm-testnet.qore.host",
      publicClient: makeMockPublicClient({ code: "0x" }),
      fetchFn: makeRestFetch({ evmWindow: { found: false } }),
    });
    const mcpClient = new QoreMcpClient({ dianaClient: diana, disableMcp: true });
    const auditor = new PqcAuditor(diana, mcpClient);
    const result = await auditor.auditContract(TARGET_ADDR);

    expect(result.targetContract).toBe(TARGET_ADDR);
    expect(result.isContract).toBe(false);
    expect(result.bytecodeBytes).toBe(0);
    expect(result.hasPqcVerifyCall).toBe(false);
    expect(result.hasPqcKeyStatusCall).toBe(false);
    expect(result.findings).toEqual([]);
    expect(result.riskScore).toBe(0);
    expect(result.maxAllowedSeverity).toBeNull();
    expect(result.recommendedPayoutWei).toBe("0");
  });

  it("flags UNREGISTERED_ADMIN_PQC_KEY when detected owner() fails 0x0A02 possessionProven", async () => {
    const vaultArtifact = loadArtifact("SealBountyVault");
    const diana = new DianaClient({
      cosmosRest: "https://api-testnet.qore.host",
      evmRpc: "https://evm-testnet.qore.host",
      publicClient: makeMockPublicClient({
        code: vaultArtifact.deployedBytecode,
        ownerAddress: OWNER_ADDR,
        pqcKeyStatus: {
          registered: true,
          algorithmId: 1,
          possessionProven: false,
          pubkeyHex: "0x1234",
        },
      }),
      fetchFn: makeRestFetch({ evmWindow: { found: false } }),
    });
    const mcpClient = new QoreMcpClient({ dianaClient: diana, disableMcp: true });
    const auditor = new PqcAuditor(diana, mcpClient);
    const result = await auditor.auditContract(TARGET_ADDR);

    expect(result.detectedOwner).toBe(OWNER_ADDR);
    expect(result.ownerPqcRegistered).toBe(true);
    expect(result.ownerPqcPossessionProven).toBe(false);
    expect(result.findings.map((f) => f.vulnClass)).toContain(
      VulnerabilityClass.UNREGISTERED_ADMIN_PQC_KEY,
    );
    expect(result.findings.map((f) => f.vulnClass)).not.toContain(
      VulnerabilityClass.MISSING_PQC_PRECOMPILE,
    );
    expect(result.riskScore).toBeGreaterThan(0);
    expect(result.maxAllowedSeverity).not.toBeNull();
  });

  it("flags OVERBROAD_EVM_WINDOW when detected owner has an open window with empty allowedTargets", async () => {
    const vaultArtifact = loadArtifact("SealBountyVault");
    const diana = new DianaClient({
      cosmosRest: "https://api-testnet.qore.host",
      evmRpc: "https://evm-testnet.qore.host",
      publicClient: makeMockPublicClient({
        code: vaultArtifact.deployedBytecode,
        ownerAddress: OWNER_ADDR,
        pqcKeyStatus: {
          registered: true,
          algorithmId: 1,
          possessionProven: true,
          pubkeyHex: "0x1234",
        },
      }),
      fetchFn: makeRestFetch({
        evmWindow: {
          found: true,
          live: true,
          opened_height: "100",
          expiry_height: "5100",
          max_txs: "25",
          used_txs: "0",
          remaining_txs: "25",
          max_value: "3000000",
          used_value: "0",
          remaining_value: "3000000",
          remaining_blocks: "4500",
          native_only: false,
          allowed_targets: [],
        },
      }),
    });
    const mcpClient = new QoreMcpClient({ dianaClient: diana, disableMcp: true });
    const auditor = new PqcAuditor(diana, mcpClient);
    const result = await auditor.auditContract(TARGET_ADDR);

    expect(result.detectedOwner).toBe(OWNER_ADDR);
    expect(result.ownerWindowExposed).toBe(true);
    expect(result.findings.map((f) => f.vulnClass)).toContain(
      VulnerabilityClass.OVERBROAD_EVM_WINDOW,
    );
  });
});

describe("QoreMcpClient transport and fallback", () => {
  it("queries @qorechain/mcp server over MCP transport and sets telemetrySource=mcp", async () => {
    const demoArtifact = loadArtifact("VulnerableDemoVault");

    // Mock upstream HTTP/JSON-RPC for @qorechain/mcp server
    const mcpUpstreamFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input.toString();
      if (init?.method === "POST" && init.body) {
        const rpc = JSON.parse(String(init.body)) as {
          id: number;
          method: string;
          params?: unknown[];
        };
        if (rpc.method === "eth_getCode") {
          return new Response(
            JSON.stringify({ jsonrpc: "2.0", id: rpc.id, result: demoArtifact.deployedBytecode }),
            { status: 200, headers: { "content-type": "application/json" } },
          );
        }
        if (rpc.method === "eth_call") {
          const callObj = (rpc.params?.[0] ?? {}) as { to?: string; data?: string };
          if (callObj.to?.toLowerCase() === "0x0000000000000000000000000000000000000a02") {
            const encoded = encodeFunctionResult({
              abi: QORE_PQC_4TUPLE_ABI,
              functionName: "pqcKeyStatus",
              result: [true, 1, true, "0x1234"],
            });
            return new Response(
              JSON.stringify({ jsonrpc: "2.0", id: rpc.id, result: encoded }),
              { status: 200, headers: { "content-type": "application/json" } },
            );
          }
          if (callObj.data?.toLowerCase().startsWith(OWNER_SELECTOR.toLowerCase())) {
            const encodedOwner = encodeAbiParameters([{ type: "address" }], [OWNER_ADDR]);
            return new Response(
              JSON.stringify({ jsonrpc: "2.0", id: rpc.id, result: encodedOwner }),
              { status: 200, headers: { "content-type": "application/json" } },
            );
          }
          return new Response(
            JSON.stringify({ jsonrpc: "2.0", id: rpc.id, result: "0x" }),
            { status: 200, headers: { "content-type": "application/json" } },
          );
        }
      }
      if (url.includes("/cosmos/auth/v1beta1/accounts/")) {
        return new Response(JSON.stringify({ account: { account_number: "1", sequence: "0" } }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url.includes("/cosmos/bank/v1beta1/balances/")) {
        return new Response(JSON.stringify({ balances: [] }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url.includes("/cosmos/staking/v1beta1/delegations/")) {
        return new Response(JSON.stringify({ delegation_responses: [] }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url.includes("/qorechain/pqc/v1/evm_window/")) {
        return new Response(JSON.stringify({ found: false }), {
          status: 404,
          headers: { "content-type": "application/json" },
        });
      }
      if (url.includes("/qorechain/pqc/v1/account/")) {
        return new Response(
          JSON.stringify({
            found: true,
            account: {
              public_key: Buffer.from([1, 2, 3, 4]).toString("base64"),
              algorithm_id: 1,
              key_type: "hybrid",
              possession_proven: true,
            },
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      return new Response(JSON.stringify({}), {
        status: 404,
        headers: { "content-type": "application/json" },
      });
    }) as typeof fetch;

    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const mcpServer = createServer({
      defaultNetwork: "testnet",
      upstream: { fetch: mcpUpstreamFetch },
    });
    await mcpServer.connect(serverTransport);

    const diana = new DianaClient({
      cosmosRest: "https://api-testnet.qore.host",
      evmRpc: "https://evm-testnet.qore.host",
      publicClient: makeMockPublicClient({ code: demoArtifact.deployedBytecode }),
      fetchFn: mcpUpstreamFetch,
    });

    const mcpClient = new QoreMcpClient({
      dianaClient: diana,
      mcpTransportFactory: () => clientTransport,
      timeoutMs: 2_000,
    });

    const auditor = new PqcAuditor(diana, mcpClient);
    const result = await auditor.auditContract(TARGET_ADDR);

    expect(result.telemetrySource).toBe("mcp");
    expect(result.isContract).toBe(true);
    expect(result.detectedOwner).toBe(OWNER_ADDR);
    expect(result.ownerPqcRegistered).toBe(true);
    expect(result.ownerPqcPossessionProven).toBe(true);
    expect(result.findings.map((f) => f.vulnClass)).toEqual([
      VulnerabilityClass.MISSING_PQC_PRECOMPILE,
    ]);

    await mcpClient.close();
    await mcpServer.close();
  });

  it("falls back cleanly to DianaClient when MCP times out", async () => {
    const demoArtifact = loadArtifact("VulnerableDemoVault");
    const diana = new DianaClient({
      cosmosRest: "https://api-testnet.qore.host",
      evmRpc: "https://evm-testnet.qore.host",
      publicClient: makeMockPublicClient({
        code: demoArtifact.deployedBytecode,
        ownerAddress: OWNER_ADDR,
        pqcKeyStatus: {
          registered: true,
          algorithmId: 1,
          possessionProven: true,
          pubkeyHex: "0x1234",
        },
      }),
      fetchFn: makeRestFetch({ evmWindow: { found: false } }),
    });

    const mcpClient = new QoreMcpClient({
      dianaClient: diana,
      timeoutMs: 40,
      callToolOverride: () =>
        new Promise((resolve) => {
          setTimeout(() => resolve({ ok: true }), 500);
        }),
    });

    const res = await mcpClient.getContractBytecode(TARGET_ADDR);
    expect(res.source).toBe("rpc-fallback");
    expect(res.bytecode).toBe(demoArtifact.deployedBytecode);

    await mcpClient.close();
  });

  it("spawns stdio MCP server and falls back hermetically to DianaClient when MCP returns UPSTREAM_UNAVAILABLE", async () => {
    const demoArtifact = loadArtifact("VulnerableDemoVault");
    const diana = new DianaClient({
      cosmosRest: "https://api-testnet.qore.host",
      evmRpc: "https://evm-testnet.qore.host",
      publicClient: makeMockPublicClient({
        code: demoArtifact.deployedBytecode,
        ownerAddress: OWNER_ADDR,
        pqcKeyStatus: {
          registered: true,
          algorithmId: 1,
          possessionProven: true,
          pubkeyHex: "0x1234",
        },
      }),
      fetchFn: makeRestFetch({ evmWindow: { found: false } }),
    });

    const tmpDir = mkdtempSync(path.join(os.tmpdir(), "sealtriage-mcp-stdio-"));
    const stubBinPath = path.join(tmpDir, "hermetic-mcp-stdio.mjs");
    writeFileSync(
      stubBinPath,
      [
        'import readline from "node:readline";',
        "const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });",
        "rl.on('line', (line) => {",
        "  if (!line.trim()) return;",
        "  const msg = JSON.parse(line);",
        "  if (msg.method === 'initialize') {",
        "    process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { protocolVersion: '2024-11-05', capabilities: { tools: {} }, serverInfo: { name: 'hermetic-qorechain-mcp', version: '0.1.0' } } }) + '\\n');",
        "  } else if (msg.method === 'tools/call') {",
        "    process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { isError: true, content: [{ type: 'text', text: JSON.stringify({ error: { code: 'UPSTREAM_UNAVAILABLE', message: 'Hermetic unreachable upstream' } }) }] } }) + '\\n');",
        "  } else if (msg.id !== undefined) {",
        "    process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: {} }) + '\\n');",
        "  }",
        "});",
      ].join("\n"),
      "utf8",
    );

    const mcpClient = new QoreMcpClient({
      dianaClient: diana,
      network: "testnet",
      mcpBinPath: stubBinPath,
      timeoutMs: 2_000,
    });

    try {
      const auditor = new PqcAuditor(diana, mcpClient);
      const result = await auditor.auditContract(TARGET_ADDR);

      expect(result.isContract).toBe(true);
      expect(result.telemetrySource).toBe("rpc-fallback");
      expect(result.detectedOwner).toBe(OWNER_ADDR);
      expect(result.findings.map((f) => f.vulnClass)).toEqual([
        VulnerabilityClass.MISSING_PQC_PRECOMPILE,
      ]);

      const accountInfo = (await mcpClient.getAccountInfo(TARGET_ADDR)) as {
        is_contract: boolean;
        source: string;
      };
      expect(accountInfo.is_contract).toBe(true);
      expect(accountInfo.source).toBe("rpc-fallback");
    } finally {
      await mcpClient.close();
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("returns null from callReadOnly when view call reverts or returns empty data", async () => {
    const diana = new DianaClient({
      cosmosRest: "https://api-testnet.qore.host",
      evmRpc: "https://evm-testnet.qore.host",
      publicClient: makeMockPublicClient({ code: "0x60006000fd", ownerAddress: null }),
      fetchFn: makeRestFetch({ evmWindow: { found: false } }),
    });

    const mcpClient = new QoreMcpClient({ dianaClient: diana, disableMcp: true });
    const data = await mcpClient.callReadOnly(TARGET_ADDR, OWNER_SELECTOR);
    expect(data).toBeNull();
    await mcpClient.close();
  });
});
