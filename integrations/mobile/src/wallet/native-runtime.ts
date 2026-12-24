import { requireNativeModule } from 'expo-modules-core';
import type { WalletAccount } from './types';

export type DisclosureMode = 'backup' | 'export';
export type ReviewKind = 'sponsoredHandoff' | 'energyHandoff' | 'tronTransaction' | 'bscTransaction' | 'sponsorship';
export type WalletSigner = Readonly<{ walletId: string; address: string; reason: string; planId?: number; directId?: number; onSigned?: () => void }>;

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
  authenticateApp?(): Promise<boolean>;
  authorizeDisclosure(walletId: string, mode: DisclosureMode, reason: string): Promise<string>;
  readonly reportsSigningAuthorization?: boolean;
  readonly sponsoredHandoff?: boolean;
  readonly nativeTransactionReview?: boolean;
  directTransferSheet?(id: number, action: 'open' | 'arm' | 'expired' | 'close', expiresAt: number, names: string): Promise<boolean>;
  reviewUsdtPlan(walletId: string, planId: number, request: string): Promise<string>;
  cancelUsdtPlan(planId: number): Promise<void>;
  // Optional iOS presentation surface. It cannot approve, sign or create an order.
  showUsdtOptions?(sheetId: number, state: string): Promise<void>;
  addListener(event: 'onUsdtSheetAction', listener: (event: { sheetId: number; action: string }) => void): { remove(): void };
  addListener(event: 'onSigningAuthorized', listener: (event: { requestId: number }) => void): { remove(): void };
  reviewAndSign(walletId: string, kind: ReviewKind, network: string, payload: string, reason: string, requestId?: number): Promise<string>;
};

// This store bundle requires its native module. Installation/keystore failures must propagate.
export function walletRuntime(): Runtime {
  return requireNativeModule<Runtime>('TronoxaWalletRuntime');
}

// Older binaries must retain the existing review sheet.
export function hasNativeTransactionReview(): boolean {
  return walletRuntime().nativeTransactionReview === true;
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
