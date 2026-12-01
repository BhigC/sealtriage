import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import dotenv from "dotenv";
import { getAddress, isAddress, type Abi } from "viem";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = path.resolve(__dirname, "../../..");

export const CANONICAL_PQC_VERIFY = "0x0000000000000000000000000000000000000A01" as const;
export const CANONICAL_PQC_KEY_STATUS = "0x0000000000000000000000000000000000000A02" as const;

export const DEFAULT_CHAIN_ID = "qorechain-diana";
export const DEFAULT_EVM_CHAIN_ID = 9800;
export const DEFAULT_COSMOS_RPC = "https://rpc-testnet.qore.host";
export const DEFAULT_COSMOS_REST = "https://api-testnet.qore.host";
export const DEFAULT_EVM_RPC = "https://evm-testnet.qore.host";
export const DEFAULT_EXPLORER_URL = "https://explore.qore.network";
export const DEFAULT_AGENT_PORT = 4001;

export interface AgentConfig {
  chainId: string;
  evmChainId: number;
  cosmosRpc: string;
  cosmosRest: string;
  evmRpc: string;
  explorerUrl: string;
  agentPort: number;
  ownerMnemonic?: string;
  ownerPrivateKey?: `0x${string}`;
  agentMnemonic?: string;
  agentPrivateKey?: `0x${string}`;
  researcherMnemonic?: string;
  researcherPrivateKey?: `0x${string}`;
  vaultAddressOverride?: `0x${string}`;
  demoTargetAddressOverride?: `0x${string}`;
  geminiApiKey?: string;
  openaiApiKey?: string;
  repoRoot: string;
  dataDir: string;
  deploymentPath: string;
  testnetKeysPath: string;
  triageLogPath: string;
  artifactsDir: string;
}

export interface DeploymentTxHashes {
  ownerPqcReg?: string;
  agentPqcReg?: string;
  researcherPqcReg?: string;
  kemKeyReg?: string;
  abstractAccountSetup?: string;
  agentWindowOpen?: string;
  vaultDeploy?: string;
  demoTargetDeploy?: string;
  scopeDemoTarget?: string;
  agentFunding?: string;
}

export interface DeploymentManifest {
  chainId: string;
  evmChainId: number;
  deployedAt: string;
  vaultAddress: `0x${string}`;
  demoTargetAddress: `0x${string}`;
  ownerAddress: `0x${string}`;
  ownerQorAddress: string;
  agentAddress: `0x${string}`;
  agentQorAddress: string;
  researcherAddress: `0x${string}`;
  researcherQorAddress: string;
  programKemPublicKeyHex: `0x${string}`;
  recipientKemKeyId: string;
  pqcVerifyAddr: `0x${string}`;
  pqcKeyStatusAddr: `0x${string}`;
  dailyCapWei: string;
  tierCapsWei: [string, string, string, string];
  txHashes?: DeploymentTxHashes;
}

export interface StoredAccountKeyMaterial {
  mnemonic?: string;
  privateKey?: `0x${string}`;
  pqcRecoveryCode?: string;
  cosmosAddress: string;
  evmAddress: `0x${string}`;
}

export interface TestnetKeysFile {
  chainId: string;
  createdAt: string;
  owner: StoredAccountKeyMaterial;
  agent: StoredAccountKeyMaterial;
  researcher: StoredAccountKeyMaterial;
  programKem: {
    keyId: string;
    publicKeyHex: `0x${string}`;
    secretKeyHex: `0x${string}`;
  };
}

export interface ContractArtifact {
  abi: Abi;
  bytecode: `0x${string}`;
  deployedBytecode: `0x${string}`;
}

function trimNonEmpty(value: string | undefined): string | undefined {
  const trimmed = value?.trim();
  return trimmed && trimmed.length > 0 ? trimmed : undefined;
}

function normalizePrivateKey(value: string | undefined, name: string): `0x${string}` | undefined {
  const trimmed = trimNonEmpty(value);
  if (!trimmed) return undefined;
  const prefixed = trimmed.startsWith("0x") ? trimmed : `0x${trimmed}`;
  if (!/^0x[0-9a-fA-F]{64}$/.test(prefixed)) {
    throw new Error(`${name} must be a 32-byte hex private key`);
  }
  return prefixed.toLowerCase() as `0x${string}`;
}

function normalizeOptionalAddress(value: string | undefined, name: string): `0x${string}` | undefined {
  const trimmed = trimNonEmpty(value);
  if (!trimmed) return undefined;
  if (!isAddress(trimmed)) {
    throw new Error(`${name} is not a valid EVM address: ${trimmed}`);
  }
  return getAddress(trimmed);
}

function parsePositiveInt(value: string | undefined, fallback: number, name: string): number {
  const trimmed = trimNonEmpty(value);
  if (!trimmed) return fallback;
  const parsed = Number(trimmed);
  if (!Number.isInteger(parsed) || parsed <= 0) {
    throw new Error(`${name} must be a positive integer, got ${trimmed}`);
  }
  return parsed;
}

export function atomicWriteJson(filePath: string, data: unknown, mode?: number): void {
  const dir = path.dirname(filePath);
  mkdirSync(dir, { recursive: true });
  const tmpPath = path.join(
    dir,
    `.${path.basename(filePath)}.${process.pid}.${Date.now()}.${Math.random().toString(16).slice(2)}.tmp`,
  );
  const serialized = `${JSON.stringify(data, null, 2)}\n`;
  try {
    writeFileSync(tmpPath, serialized, mode !== undefined ? { encoding: "utf8", mode } : { encoding: "utf8" });
    renameSync(tmpPath, filePath);
  } catch (err) {
    try {
      if (existsSync(tmpPath)) {
        rmSync(tmpPath, { force: true });
      }
    } catch {
      // Ignore cleanup failures after write error
    }
    throw err;
  }
}

export function loadConfig(env?: NodeJS.ProcessEnv, rootDir: string = REPO_ROOT): AgentConfig {
  if (env === undefined) {
    const envPath = path.join(rootDir, ".env");
    if (existsSync(envPath)) {
      dotenv.config({ path: envPath });
    }
  }
  const source = env ?? process.env;
  const dataDir = trimNonEmpty(source.SEATRIAGE_DATA_DIR)
    ? path.resolve(rootDir, trimNonEmpty(source.SEATRIAGE_DATA_DIR)!)
    : path.join(rootDir, ".data");

  return {
    chainId: trimNonEmpty(source.QORE_CHAIN_ID) ?? DEFAULT_CHAIN_ID,
    evmChainId: parsePositiveInt(source.QORE_EVM_CHAIN_ID, DEFAULT_EVM_CHAIN_ID, "QORE_EVM_CHAIN_ID"),
    cosmosRpc: (trimNonEmpty(source.QORE_COSMOS_RPC) ?? DEFAULT_COSMOS_RPC).replace(/\/+$/, ""),
    cosmosRest: (trimNonEmpty(source.QORE_COSMOS_REST) ?? DEFAULT_COSMOS_REST).replace(/\/+$/, ""),
    evmRpc: (trimNonEmpty(source.QORE_EVM_RPC) ?? DEFAULT_EVM_RPC).replace(/\/+$/, ""),
    explorerUrl: (trimNonEmpty(source.QORE_EXPLORER_URL) ?? DEFAULT_EXPLORER_URL).replace(/\/+$/, ""),
    agentPort: parsePositiveInt(source.AGENT_PORT, DEFAULT_AGENT_PORT, "AGENT_PORT"),
    ownerMnemonic: trimNonEmpty(source.OWNER_MNEMONIC),
    ownerPrivateKey: normalizePrivateKey(source.OWNER_PRIVATE_KEY, "OWNER_PRIVATE_KEY"),
    agentMnemonic: trimNonEmpty(source.AGENT_MNEMONIC),
    agentPrivateKey: normalizePrivateKey(source.AGENT_PRIVATE_KEY, "AGENT_PRIVATE_KEY"),
    researcherMnemonic: trimNonEmpty(source.RESEARCHER_MNEMONIC),
    researcherPrivateKey: normalizePrivateKey(source.RESEARCHER_PRIVATE_KEY, "RESEARCHER_PRIVATE_KEY"),
    vaultAddressOverride: normalizeOptionalAddress(source.VAULT_ADDRESS, "VAULT_ADDRESS"),
    demoTargetAddressOverride: normalizeOptionalAddress(source.DEMO_TARGET_ADDRESS, "DEMO_TARGET_ADDRESS"),
    geminiApiKey: trimNonEmpty(source.GEMINI_API_KEY),
    openaiApiKey: trimNonEmpty(source.OPENAI_API_KEY),
    repoRoot: rootDir,
    dataDir,
    deploymentPath: path.join(dataDir, "deployment.json"),
    testnetKeysPath: path.join(dataDir, "testnet-keys.json"),
    triageLogPath: path.join(dataDir, "triage-log.json"),
    artifactsDir: path.join(rootDir, "contracts", "artifacts", "src"),
  };
}

export function loadDeployment(deploymentPath?: string): DeploymentManifest | null {
  const targetPath = deploymentPath ?? loadConfig().deploymentPath;
  if (!existsSync(targetPath)) {
    return null;
  }
  const raw = readFileSync(targetPath, "utf8").trim();
  if (!raw) {
    return null;
  }
  return JSON.parse(raw) as DeploymentManifest;
}

export function saveDeployment(manifest: DeploymentManifest, deploymentPath?: string): void {
  const targetPath = deploymentPath ?? loadConfig().deploymentPath;
  atomicWriteJson(targetPath, manifest);
}

export function loadTestnetKeys(keysPath?: string): TestnetKeysFile | null {
  const targetPath = keysPath ?? loadConfig().testnetKeysPath;
  if (!existsSync(targetPath)) {
    return null;
  }
  const raw = readFileSync(targetPath, "utf8").trim();
  if (!raw) {
    return null;
  }
  return JSON.parse(raw) as TestnetKeysFile;
}

export function saveTestnetKeys(keys: TestnetKeysFile, keysPath?: string): void {
  const targetPath = keysPath ?? loadConfig().testnetKeysPath;
  atomicWriteJson(targetPath, keys, 0o600);
}

export function loadArtifact(
  contractName: "SealBountyVault" | "VulnerableDemoVault",
  artifactsDir?: string,
): ContractArtifact {
  const baseDir = artifactsDir ?? loadConfig().artifactsDir;
  const artifactPath = path.join(baseDir, `${contractName}.sol`, `${contractName}.json`);
  if (!existsSync(artifactPath)) {
    throw new Error(`Compiled Hardhat artifact not found at ${artifactPath}. Run contracts compile first.`);
  }
  const parsed = JSON.parse(readFileSync(artifactPath, "utf8")) as {
    abi: Abi;
    bytecode: string;
    deployedBytecode: string;
  };
  return {
    abi: parsed.abi,
    bytecode: parsed.bytecode as `0x${string}`,
    deployedBytecode: parsed.deployedBytecode as `0x${string}`,
  };
}
