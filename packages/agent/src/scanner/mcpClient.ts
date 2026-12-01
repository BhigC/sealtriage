import { createRequire } from "node:module";
import path from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import type { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import { toQorAddress } from "@qorechain/evm";
import { getAddress, isAddress } from "viem";
import type {
  DianaClient,
  EvmWindowStatus,
  PqcKeyStatusOnChain,
} from "../chain/diana.js";

const DEFAULT_MCP_TIMEOUT_MS = 5_000;
const require = createRequire(import.meta.url);

function resolveDefaultMcpBinPath(): string {
  const pkgJsonPath = require.resolve("@qorechain/mcp/package.json");
  return path.join(path.dirname(pkgJsonPath), "dist", "bin.js");
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

async function withTimeout<T>(
  promise: Promise<T>,
  timeoutMs: number,
  label: string,
): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          reject(new Error(`${label} timed out after ${timeoutMs}ms`));
        }, timeoutMs);
      }),
    ]);
  } finally {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
  }
}

function parseMcpToolResult(raw: unknown): Record<string, unknown> {
  if (!isPlainRecord(raw)) {
    throw new Error("Unexpected non-object MCP tool response");
  }
  if (raw.isError === true) {
    const contentArr = Array.isArray(raw.content) ? raw.content : [];
    const firstText = contentArr.find(
      (c): c is { type: "text"; text: string } =>
        isPlainRecord(c) && c.type === "text" && typeof c.text === "string",
    );
    throw new Error(firstText?.text ?? "MCP tool returned isError=true");
  }
  if (isPlainRecord(raw.structuredContent)) {
    return raw.structuredContent;
  }
  const contentArr = Array.isArray(raw.content) ? raw.content : [];
  const textPart = contentArr.find(
    (c): c is { type: "text"; text: string } =>
      isPlainRecord(c) && c.type === "text" && typeof c.text === "string",
  );
  if (textPart) {
    const parsed = JSON.parse(textPart.text) as unknown;
    if (isPlainRecord(parsed)) {
      return parsed;
    }
  }
  throw new Error("MCP tool response contained neither structuredContent nor JSON text");
}

function toStringOrZero(value: unknown): string {
  if (typeof value === "string" && value.length > 0) return value;
  if (typeof value === "number" && Number.isFinite(value)) return String(value);
  return "0";
}

function toNumOrZero(value: unknown): number {
  const n = Number(value);
  return Number.isFinite(n) ? n : 0;
}

export interface QoreMcpClientOptions {
  dianaClient: DianaClient;
  network?: "testnet" | "mainnet";
  timeoutMs?: number;
  mcpBinPath?: string;
  mcpTransportFactory?: () => Transport;
  callToolOverride?: (
    name: string,
    args: Record<string, unknown>,
  ) => Promise<Record<string, unknown>>;
  disableMcp?: boolean;
}

export class QoreMcpClient {
  readonly dianaClient: DianaClient;
  readonly network: "testnet" | "mainnet";
  readonly timeoutMs: number;
  private readonly mcpBinPath: string;
  private readonly mcpTransportFactory?: () => Transport;
  private readonly callToolOverride?: (
    name: string,
    args: Record<string, unknown>,
  ) => Promise<Record<string, unknown>>;
  private readonly disableMcp: boolean;

  private client: Client | null = null;
  private transport: Transport | null = null;
  private connectPromise: Promise<Client> | null = null;

  constructor(opts: QoreMcpClientOptions) {
    this.dianaClient = opts.dianaClient;
    this.network = opts.network ?? "testnet";
    this.timeoutMs = opts.timeoutMs ?? DEFAULT_MCP_TIMEOUT_MS;
    this.mcpBinPath = opts.mcpBinPath ?? resolveDefaultMcpBinPath();
    this.mcpTransportFactory = opts.mcpTransportFactory;
    this.callToolOverride = opts.callToolOverride;
    this.disableMcp = opts.disableMcp ?? false;
  }

  private async resetConnection(): Promise<void> {
    const client = this.client;
    const transport = this.transport;
    this.client = null;
    this.transport = null;
    this.connectPromise = null;
    await Promise.allSettled([
      client?.close() ?? Promise.resolve(),
      transport?.close() ?? Promise.resolve(),
    ]);
  }

  private async ensureConnected(): Promise<Client> {
    if (this.client) {
      return this.client;
    }
    if (this.connectPromise) {
      return this.connectPromise;
    }
    this.connectPromise = (async () => {
      const transport = this.mcpTransportFactory
        ? this.mcpTransportFactory()
        : new StdioClientTransport({
            command: process.execPath,
            args: [this.mcpBinPath, "--network", this.network],
            stderr: "ignore",
          });
      const client = new Client(
        { name: "sealtriage-scanner", version: "0.1.0" },
        { capabilities: {} },
      );
      try {
        await withTimeout(
          client.connect(transport),
          this.timeoutMs,
          "MCP connect",
        );
        this.client = client;
        this.transport = transport;
        return client;
      } catch (err) {
        this.client = null;
        this.transport = null;
        await Promise.allSettled([client.close(), transport.close()]);
        throw err;
      } finally {
        this.connectPromise = null;
      }
    })();
    return this.connectPromise;
  }

  private async invokeTool(
    name: string,
    args: Record<string, unknown>,
  ): Promise<Record<string, unknown>> {
    if (this.disableMcp) {
      throw new Error("MCP disabled");
    }
    if (this.callToolOverride) {
      return withTimeout(
        this.callToolOverride(name, args),
        this.timeoutMs,
        `MCP tool ${name}`,
      );
    }
    const client = await this.ensureConnected();
    try {
      const raw = await withTimeout(
        client.callTool(
          { name, arguments: args },
          undefined,
          { timeout: this.timeoutMs },
        ),
        this.timeoutMs,
        `MCP tool ${name}`,
      );
      return parseMcpToolResult(raw);
    } catch (err) {
      await this.resetConnection();
      throw err;
    }
  }

  async close(): Promise<void> {
    await this.resetConnection();
  }

  async getAccountInfo(address: string): Promise<unknown> {
    const normalized = isAddress(address) ? getAddress(address) : address;
    try {
      return await this.invokeTool("get_address_info", {
        network: this.network,
        address: normalized,
      });
    } catch {
      const evmAddress = isAddress(normalized) ? getAddress(normalized) : undefined;
      const qorAddress = evmAddress ? toQorAddress(evmAddress) : normalized;
      const [code, evmWindow] = await Promise.all([
        evmAddress
          ? withTimeout(
              this.dianaClient.publicClient.getCode({ address: evmAddress }),
              this.timeoutMs,
              "eth_getCode fallback",
            ).catch(() => "0x" as const)
          : Promise.resolve("0x" as const),
        this.dianaClient.getEvmWindowStatus(qorAddress),
      ]);
      const pqcStatus = evmAddress
        ? await this.dianaClient.getPqcKeyStatusOnChain(evmAddress)
        : undefined;
      return {
        network: this.network,
        address: {
          bech32: qorAddress,
          hex: evmAddress ?? normalized,
        },
        is_contract: typeof code === "string" && code !== "0x" && code.length > 2,
        pq_key_registered: pqcStatus?.registered ?? false,
        evm_window: evmWindow,
        source: "rpc-fallback",
      };
    }
  }

  async getContractBytecode(
    address: `0x${string}`,
  ): Promise<{ bytecode: `0x${string}`; source: "mcp" | "rpc-fallback" }> {
    const checksummed = getAddress(address);
    let mcpInfo: Record<string, unknown> | null = null;
    try {
      mcpInfo = await this.invokeTool("get_address_info", {
        network: this.network,
        address: checksummed,
      });
    } catch {
      mcpInfo = null;
    }

    if (mcpInfo !== null) {
      if (mcpInfo.is_contract === false) {
        return { bytecode: "0x", source: "mcp" };
      }
      const code = await withTimeout(
        this.dianaClient.publicClient.getCode({ address: checksummed }),
        this.timeoutMs,
        "eth_getCode",
      );
      return {
        bytecode: (code ?? "0x") as `0x${string}`,
        source: "mcp",
      };
    }

    const code = await withTimeout(
      this.dianaClient.publicClient.getCode({ address: checksummed }),
      this.timeoutMs,
      "eth_getCode fallback",
    );
    return {
      bytecode: (code ?? "0x") as `0x${string}`,
      source: "rpc-fallback",
    };
  }

  async callReadOnlyWithSource(
    to: `0x${string}`,
    data: `0x${string}`,
  ): Promise<{ data: `0x${string}` | null; source: "mcp" | "rpc-fallback" }> {
    const checksummed = getAddress(to);
    try {
      const res = await this.invokeTool("read_contract", {
        network: this.network,
        to: checksummed,
        data,
      });
      if (
        res.reverted === true ||
        typeof res.result !== "string" ||
        res.result === "0x" ||
        res.result.length <= 2
      ) {
        return { data: null, source: "mcp" };
      }
      return { data: res.result as `0x${string}`, source: "mcp" };
    } catch {
      try {
        const res = await withTimeout(
          this.dianaClient.publicClient.call({ to: checksummed, data }),
          this.timeoutMs,
          "eth_call fallback",
        );
        if (!res.data || res.data === "0x") {
          return { data: null, source: "rpc-fallback" };
        }
        return { data: res.data, source: "rpc-fallback" };
      } catch {
        return { data: null, source: "rpc-fallback" };
      }
    }
  }

  async callReadOnly(
    to: `0x${string}`,
    data: `0x${string}`,
  ): Promise<`0x${string}` | null> {
    const { data: result } = await this.callReadOnlyWithSource(to, data);
    return result;
  }

  async getPqStatus(address: `0x${string}`): Promise<{
    keyStatus: PqcKeyStatusOnChain;
    evmWindow: EvmWindowStatus;
    source: "mcp" | "rpc-fallback";
  }> {
    const checksummed = getAddress(address);
    const qorAddress = toQorAddress(checksummed);
    try {
      const res = await this.invokeTool("get_pq_status", {
        network: this.network,
        target: checksummed,
      });
      const status = isPlainRecord(res.address_status) ? res.address_status : null;
      if (!status) {
        throw new Error("MCP get_pq_status missing address_status");
      }
      const win = isPlainRecord(status.evm_window) ? status.evm_window : {};
      const addrObj = isPlainRecord(status.address) ? status.address : {};
      const bech32 =
        typeof addrObj.bech32 === "string" && addrObj.bech32.length > 0
          ? addrObj.bech32
          : qorAddress;
      const allowedTargets = Array.isArray(win.allowed_targets)
        ? win.allowed_targets.filter((t): t is string => typeof t === "string")
        : [];
      return {
        keyStatus: {
          registered: status.registered === true,
          algorithmId: toNumOrZero(status.algorithm_id),
          possessionProven: status.possession_proven === true,
          pubkeyHex: "0x",
        },
        evmWindow: {
          address: bech32,
          found: win.found === true,
          live: win.live === true,
          openedHeight: toStringOrZero(win.opened_height),
          expiryHeight: toStringOrZero(win.expiry_height),
          maxTxs: toNumOrZero(win.max_txs),
          usedTxs: toNumOrZero(win.used_txs),
          remainingTxs: toNumOrZero(win.remaining_txs),
          maxValueUqor: toStringOrZero(win.max_value_uqor),
          usedValueUqor: toStringOrZero(win.used_value_uqor),
          remainingValueUqor: toStringOrZero(win.remaining_value_uqor),
          remainingBlocks: toNumOrZero(win.remaining_blocks),
          nativeOnly: win.native_only === true,
          allowedTargets,
        },
        source: "mcp",
      };
    } catch {
      const [keyStatus, evmWindow] = await Promise.all([
        this.dianaClient.getPqcKeyStatusOnChain(checksummed),
        this.dianaClient.getEvmWindowStatus(qorAddress),
      ]);
      return {
        keyStatus,
        evmWindow,
        source: "rpc-fallback",
      };
    }
  }
}
