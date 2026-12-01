"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import {
  addQoreChainNetwork,
  discoverEvmProviders,
  qorechainTestnet,
  switchChain,
  toHexChainId,
  toQorAddress,
  type Eip1193Provider,
} from "@qorechain/evm";
import {
  useAccount,
  useBalance,
  useConnect,
  usePqcStatus,
  useTx,
} from "@qorechain/react";
import { explorerTxUrl, getNetwork, qorToEvm } from "@qorechain/sdk";
import { getAddress, parseEther, toHex } from "viem";
import { DIANA_EXPLORER_URL } from "@/lib/format";

export const DIANA_CHAIN_ID = "qorechain-diana";
export const DIANA_EVM_CHAIN_ID = qorechainTestnet.id; // 9800

interface InjectedQoreX {
  request?: Eip1193Provider["request"];
  ethereum?: Eip1193Provider;
  evm?: Eip1193Provider;
  enable?: (chainId: string) => Promise<void>;
  getKey?: (chainId: string) => Promise<{ bech32Address?: string }>;
  isQoreX?: boolean;
}

declare global {
  interface Window {
    qorex?: InjectedQoreX;
    ethereum?: Eip1193Provider & { isQoreX?: boolean };
    keplr?: unknown;
  }
}

export interface QoreXTopUpResult {
  txHash: string;
  explorerUrl: string;
  amountQor: string;
}

export interface UseQoreXResult {
  qorexDetected: boolean;
  providerKind: "qorex" | "eip1193" | "keplr" | "none";
  isConnected: boolean;
  isConnecting: boolean;
  evmAddress: string | null;
  qorAddress: string | null;
  chainIdHex: string | null;
  isOnDianaChain: boolean;
  balanceQor: string | null;
  pqcRegistered: boolean;
  pqcLoading: boolean;
  statusMessage: string | null;
  error: string | null;
  connect: () => Promise<void>;
  disconnect: () => void;
  ensureDianaNetwork: () => Promise<void>;
  topUpAgentReserve: (
    agentEvmAddress: string,
    agentQorAddress?: string,
    amountQor?: string,
  ) => Promise<QoreXTopUpResult>;
  isToppingUp: boolean;
  lastTopUp: QoreXTopUpResult | null;
}

function getInjectedEvmProvider(): {
  provider: Eip1193Provider | null;
  isQoreX: boolean;
} {
  if (typeof window === "undefined") {
    return { provider: null, isQoreX: false };
  }
  if (window.qorex) {
    if (window.qorex.ethereum && typeof window.qorex.ethereum.request === "function") {
      return { provider: window.qorex.ethereum, isQoreX: true };
    }
    if (window.qorex.evm && typeof window.qorex.evm.request === "function") {
      return { provider: window.qorex.evm, isQoreX: true };
    }
    if (typeof window.qorex.request === "function") {
      return { provider: { request: window.qorex.request.bind(window.qorex) }, isQoreX: true };
    }
  }
  if (window.ethereum && typeof window.ethereum.request === "function") {
    return { provider: window.ethereum, isQoreX: Boolean(window.ethereum.isQoreX) };
  }
  return { provider: null, isQoreX: false };
}

export function useQoreX(): UseQoreXResult {
  const account = useAccount();
  const { connect: sdkConnect, disconnect: sdkDisconnect, isConnecting, error: connectError } =
    useConnect();
  const { sendTokens } = useTx();

  const [discoveredQoreXProvider, setDiscoveredQoreXProvider] = useState<Eip1193Provider | null>(
    null,
  );
  const [providerKind, setProviderKind] = useState<"qorex" | "eip1193" | "keplr" | "none">("none");
  const [chainIdHex, setChainIdHex] = useState<string | null>(null);
  const [localError, setLocalError] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [isToppingUp, setIsToppingUp] = useState(false);
  const [lastTopUp, setLastTopUp] = useState<QoreXTopUpResult | null>(null);

  useEffect(() => {
    let active = true;
    if (typeof window === "undefined") return;

    const { provider, isQoreX } = getInjectedEvmProvider();
    if (isQoreX || window.qorex) {
      setProviderKind("qorex");
    } else if (provider) {
      setProviderKind("eip1193");
    } else if (window.keplr) {
      setProviderKind("keplr");
    } else {
      setProviderKind("none");
    }

    discoverEvmProviders(150)
      .then((providers) => {
        if (!active) return;
        const qorexDetail = providers.find(
          (p) =>
            p.info.name.toLowerCase().includes("qorex") ||
            p.info.rdns.toLowerCase().includes("qore"),
        );
        if (qorexDetail) {
          setDiscoveredQoreXProvider(qorexDetail.provider);
          setProviderKind("qorex");
        }
      })
      .catch(() => {
        // Ignore EIP-6963 discovery issues in unsupported browsers
      });

    return () => {
      active = false;
    };
  }, []);

  const activeEvmProvider = useMemo(() => {
    if (discoveredQoreXProvider) return discoveredQoreXProvider;
    return getInjectedEvmProvider().provider;
  }, [discoveredQoreXProvider]);

  const evmAddress = useMemo(() => {
    if (account.addresses.evm) {
      try {
        return getAddress(account.addresses.evm);
      } catch {
        return account.addresses.evm;
      }
    }
    if (account.addresses.native) {
      try {
        return getAddress(qorToEvm(account.addresses.native));
      } catch {
        return null;
      }
    }
    return null;
  }, [account.addresses.evm, account.addresses.native]);

  const qorAddress = useMemo(() => {
    if (account.addresses.native) return account.addresses.native;
    if (account.addresses.evm) {
      try {
        return toQorAddress(account.addresses.evm);
      } catch {
        return null;
      }
    }
    return null;
  }, [account.addresses.evm, account.addresses.native]);

  const pqcQuery = usePqcStatus(qorAddress ?? undefined, {
    enabled: Boolean(account.isConnected && qorAddress),
  });
  const balanceQuery = useBalance(qorAddress ?? undefined, {
    denom: "uqor",
    enabled: Boolean(account.isConnected && qorAddress),
  });

  const balanceQor = useMemo(() => {
    if (!balanceQuery.data?.amount) return null;
    const raw = Number(balanceQuery.data.amount);
    if (!Number.isFinite(raw)) return null;
    return (raw / 1_000_000).toFixed(3).replace(/\.?0+$/, "");
  }, [balanceQuery.data]);

  const isOnDianaChain = useMemo(() => {
    if (!account.isConnected) return false;
    if (account.wallet === "keplr" || account.wallet === "leap") return true;
    if (!chainIdHex) return true;
    return chainIdHex.toLowerCase() === toHexChainId(DIANA_EVM_CHAIN_ID).toLowerCase();
  }, [account.isConnected, account.wallet, chainIdHex]);

  const ensureDianaNetwork = useCallback(async () => {
    if (!activeEvmProvider) {
      throw new Error("No QoreX or EIP-1193 provider detected in this browser.");
    }
    try {
      await switchChain(activeEvmProvider, DIANA_EVM_CHAIN_ID);
    } catch {
      const testnet = getNetwork("testnet");
      await addQoreChainNetwork(activeEvmProvider, testnet, {
        chainId: DIANA_EVM_CHAIN_ID,
        blockExplorerUrl: DIANA_EXPLORER_URL,
      });
      await switchChain(activeEvmProvider, DIANA_EVM_CHAIN_ID);
    }
    const nextChainId = (await activeEvmProvider.request({
      method: "eth_chainId",
    })) as string;
    setChainIdHex(nextChainId);
  }, [activeEvmProvider]);

  const connect = useCallback(async () => {
    setLocalError(null);
    setStatusMessage(null);

    if (activeEvmProvider) {
      try {
        await sdkConnect({ kind: "evm", provider: activeEvmProvider });
        try {
          const currentChain = (await activeEvmProvider.request({
            method: "eth_chainId",
          })) as string;
          setChainIdHex(currentChain);
          if (currentChain.toLowerCase() !== toHexChainId(DIANA_EVM_CHAIN_ID).toLowerCase()) {
            await ensureDianaNetwork();
          }
        } catch {
          // Keep connection active even if wallet declined network switch
        }
        setStatusMessage("Connected to QoreChain Diana (9800)");
        return;
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        setLocalError(msg);
        return;
      }
    }

    if (typeof window !== "undefined" && window.keplr) {
      try {
        await sdkConnect({ kind: "keplr" });
        setStatusMessage("Connected via Cosmos wallet on qorechain-diana");
        return;
      } catch (err) {
        setLocalError(err instanceof Error ? err.message : String(err));
        return;
      }
    }

    setStatusMessage(
      "QoreX extension is not installed in this browser — demo & read-only agent controls remain active.",
    );
  }, [activeEvmProvider, ensureDianaNetwork, sdkConnect]);

  const disconnect = useCallback(() => {
    sdkDisconnect();
    setChainIdHex(null);
    setLocalError(null);
    setStatusMessage(null);
  }, [sdkDisconnect]);

  const topUpAgentReserve = useCallback(
    async (
      agentEvmAddress: string,
      agentQorAddress?: string,
      amountQor = "0.25",
    ): Promise<QoreXTopUpResult> => {
      setLocalError(null);
      setIsToppingUp(true);
      try {
        if (!account.isConnected) {
          throw new Error("Connect QoreX first to top up the triageAgent reserve.");
        }

        if (account.wallet === "keplr" || account.wallet === "leap") {
          const recipient = agentQorAddress || toQorAddress(agentEvmAddress);
          const uqorAmount = String(Math.round(Number(amountQor) * 1_000_000));
          const res = await sendTokens(
            recipient,
            [{ denom: "uqor", amount: uqorAmount }],
            { memo: "sealtriage:qorex-topup" },
          );
          const result: QoreXTopUpResult = {
            txHash: res.transactionHash,
            explorerUrl: explorerTxUrl({ explorerUrl: DIANA_EXPLORER_URL }, res.transactionHash),
            amountQor,
          };
          setLastTopUp(result);
          void balanceQuery.refetch();
          return result;
        }

        if (!activeEvmProvider || !evmAddress) {
          throw new Error("No active EVM signer available for top-up.");
        }

        await ensureDianaNetwork();
        const txHash = (await activeEvmProvider.request({
          method: "eth_sendTransaction",
          params: [
            {
              from: evmAddress,
              to: getAddress(agentEvmAddress),
              value: toHex(parseEther(amountQor)),
            },
          ],
        })) as string;

        const result: QoreXTopUpResult = {
          txHash,
          explorerUrl: explorerTxUrl({ explorerUrl: DIANA_EXPLORER_URL }, txHash),
          amountQor,
        };
        setLastTopUp(result);
        void balanceQuery.refetch();
        return result;
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        setLocalError(message);
        throw new Error(message);
      } finally {
        setIsToppingUp(false);
      }
    },
    [account.isConnected, account.wallet, activeEvmProvider, balanceQuery, ensureDianaNetwork, evmAddress, sendTokens],
  );

  return {
    qorexDetected: providerKind === "qorex",
    providerKind,
    isConnected: account.isConnected,
    isConnecting,
    evmAddress,
    qorAddress,
    chainIdHex,
    isOnDianaChain,
    balanceQor,
    pqcRegistered: pqcQuery.isRegistered,
    pqcLoading: pqcQuery.isLoading,
    statusMessage,
    error: localError ?? (connectError ? connectError.message : null),
    connect,
    disconnect,
    ensureDianaNetwork,
    topUpAgentReserve,
    isToppingUp,
    lastTopUp,
  };
}
