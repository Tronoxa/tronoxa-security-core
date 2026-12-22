import { requireNativeModule } from 'expo-modules-core';
import type { WalletAccount } from './types';

export type DisclosureMode = 'backup' | 'export';
export type ReviewKind = 'tronTransaction' | 'bscTransaction' | 'sponsorship';
export type WalletSigner = Readonly<{ walletId: string; address: string; reason: string; onSigned?: () => void }>;

export function isWalletAuthorizationCancelled(error: unknown): boolean {
  if (!error || typeof error !== 'object') return false;
  const nativeError = error as { code?: string; message?: string };
  return nativeError.code === 'E_AUTH_CANCELLED' || nativeError.message === 'E_AUTH_CANCELLED';
}

type Runtime = {
  bootstrap(): Promise<{ reinstalled: boolean; migratedWallets: number }>;
  acknowledgeReinstallCleanup(): Promise<void>;
  accounts(): Promise<{ wallets: WalletAccount[]; activeWalletId: string | null }>;
  selectWallet(id: string | null): Promise<void>;
  renameWallet(id: string, name: string): Promise<void>;
  setDefaultWallet(id: string): Promise<void>;
  deleteWallet(id: string): Promise<void>;
  createWallet(name: string, words: number): Promise<string>;
  deriveWallet(sourceId: string, name: string): Promise<string>;
  addWatchOnly(name: string, tron: string, bsc: string | null): Promise<string>;
  provisionBscAddress(walletId: string): Promise<string>;
  authorizeDisclosure(walletId: string, mode: DisclosureMode, reason: string): Promise<string>;
  readonly reportsSigningAuthorization?: boolean;
  addListener(event: 'onSigningAuthorized', listener: (event: { requestId: number }) => void): { remove(): void };
  reviewAndSign(walletId: string, kind: ReviewKind, network: string, payload: string, reason: string, requestId?: number): Promise<string>;
};

// This store bundle requires its native module. Installation/keystore failures must propagate.
export function walletRuntime(): Runtime {
  return requireNativeModule<Runtime>('TronoxaWalletRuntime');
}

let bootstrap: ReturnType<Runtime['bootstrap']> | undefined;
export function initializeNativeWallets() {
  return bootstrap ??= walletRuntime().bootstrap().catch(error => {
    bootstrap = undefined;
    throw error;
  });
}
export async function readNativeAccounts() {
  await initializeNativeWallets();
  return walletRuntime().accounts();
}
export async function signerForWallet(id: string, reason: string): Promise<WalletSigner> {
  const entry = (await readNativeAccounts()).wallets.find(w => w.id === id);
  if (!entry || entry.isWatchOnly || entry.type === 'watch_only') throw new Error('wallet_cannot_sign');
  return { walletId: entry.id, address: entry.address, reason };
}
