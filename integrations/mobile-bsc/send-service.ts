import type {
  BscReadClient,
  BscToken,
  FeeEstimate,
  PreparedTransaction,
  TransactionSigner,
} from '@tronoxa/bsc-core';
import type { TronoxaBscCore } from './adapter';
import { BSC_FEATURE_FLAGS, type BscFeatureFlags } from './feature-flags';
import {
  listStoredBscTransactions,
  matchesUnseenEnergyFee,
  markStoredBscTransactionNetworkSeen,
  storePendingBscTransaction,
  updateStoredBscTransaction,
  type StoredBscTransaction,
} from './pending-transactions';
import {
  deleteSignedBscTransaction,
  loadSignedBscTransaction,
  storeSignedBscTransaction,
} from './signed-transaction-outbox';

const QUOTE_LIFETIME_MS = 120_000;
const PREFLIGHT_FRESH_MS = 30_000;
const MAX_REMEMBERED_QUOTES = 256;
const DEFAULT_MAXIMUM_FEE_WEI = 10_000_000_000_000_000n;
const DEFAULT_MAXIMUM_GAS_PRICE_WEI = 20_000_000_000n;
const REPLACEMENT_GAS_BUMP_BPS = 12_000n;
const CANCEL_GAS_LIMIT = 21_000n;
const BROADCAST_ATTEMPTS = 3;
const BROADCAST_RETRY_DELAY_MS = 1_500;
const FIRST_CONFIRMATION_TIMEOUT_MS = 45_000;
const FIRST_CONFIRMATION_POLL_MS = 2_000;

export type BscSendAsset =
  | Readonly<{ kind: 'BNB' }>
  | Readonly<{ kind: 'USDT_BEP20'; token: BscToken }>;

export type BscSendQuote = Readonly<{
  id: string;
  chainId: 56 | 97;
  walletId: string;
  asset: BscSendAsset;
  from: string;
  recipient: string;
  amountBaseUnits: bigint;
  nonce: number;
  fee: FeeEstimate;
  createdAtMs: number;
}>;

export type WithAuthorizedBscSigner = <T>(
  expectedAddress: string,
  operation: (signer: TransactionSigner) => Promise<T>,
) => Promise<T>;

export type BscSendProgress = 'broadcasting' | 'confirming';
export type BscSendContext = Readonly<{
  energyOrderId?: string;
  energyExpiresAt?: number;
  verifyExpiredEnergyOrder?: (orderId: string) => Promise<boolean>;
  beforeEnergyPayment?: (hash: string) => Promise<void>;
  onProgress?: (progress: BscSendProgress) => void;
  onRequote?: (quote: BscSendQuote) => void;
}>;

export type ReplacePendingBscRequest = Readonly<{
  walletId: string;
  hash: string;
  mode: 'speed-up' | 'cancel';
}>;

export type BscSendServiceConfig = Readonly<{
  core: TronoxaBscCore;
  client: BscReadClient;
  /** Code-reviewed token configuration; never supplied by UI or remote data. */
  usdtToken?: BscToken;
  flags?: BscFeatureFlags;
  maximumFeeWei?: bigint;
  maximumGasPriceWei?: bigint;
  now?: () => number;
}>;

export type PrepareBscSendRequest = Readonly<{
  walletId: string;
  from: string;
  recipient: string;
  amount: string;
  asset: 'BNB' | 'USDT_BEP20';
}>;

// A foreground refresh and the payment sender share the same hash-keyed
// secure outbox, including across runtime recreation.
const pendingChecks = new Map<string, Promise<void>>();
const submittingFees = new Set<string>();

export function createBscSendService(config: BscSendServiceConfig) {
  const flags = config.flags ?? BSC_FEATURE_FLAGS;
  const now = config.now ?? Date.now;
  const feeGuard = Object.freeze({
    maximumFeeWei: config.maximumFeeWei ?? DEFAULT_MAXIMUM_FEE_WEI,
    maximumGasPriceWei: config.maximumGasPriceWei ?? DEFAULT_MAXIMUM_GAS_PRICE_WEI,
  });
  const nonceCoordinator = new config.core.NonceCoordinator();
  const inFlight = new Map<string, Promise<StoredBscTransaction>>();
  const completed = new Map<string, StoredBscTransaction>();
  const consumed = new Set<string>();
  const replacements = new Map<string, Promise<StoredBscTransaction>>();
  let spendRevision = 0;
  type CheckedDirectQuote = { quote: BscSendQuote; balances: Awaited<ReturnType<typeof readBalances>> };
  const directQuotes = new WeakMap<BscSendQuote, () => Promise<CheckedDirectQuote>>();

  type AccountReads = {
    started: number;
    token: Promise<bigint>;
    bnb: Promise<bigint>;
    gasPrice: Promise<bigint>;
  };

  // One draft per mounted send screen, bound to this service's chain and token.
  function createDirectPreflight(walletId: string, sender: string, kind: PrepareBscSendRequest['asset']) {
    const asset = resolveAsset(kind);
    const from = config.core.toChecksumAddress(sender);
    let balance: { token: Promise<bigint>; started: number; revision: number } | undefined;
    let account: AccountReads | undefined;
    let loading: Promise<bigint> | undefined;
    let queue = Promise.resolve();
    const until = new WeakMap<BscSendQuote, number>();
    const checked = new WeakMap<BscSendQuote, CheckedDirectQuote>();
    let draft: { key: string; reads: AccountReads; result: Promise<BscSendQuote> } | undefined;

    function tokenBalance() {
      const time = now();
      if (balance && balance.revision === spendRevision && time >= balance.started && time - balance.started < PREFLIGHT_FRESH_MS) {
        return balance.token;
      }
      if (loading && balance?.revision === spendRevision) return loading;
      const token = asset.kind === 'BNB' ? config.client.getBnbBalance(from)
        : config.client.getTokenBalance(from, asset.token);
      loading = token;
      const clear = () => { if (loading === token) loading = undefined; };
      void token.then(clear, clear);
      balance = { token, started: time, revision: spendRevision };
      void token.catch(() => { if (balance?.token === token) balance = undefined; });
      return token;
    }

    // MAX has always used a 15-second live BNB balance. Keep that cadence
    // independent of the quote, reusing the same initial read. An unchanged
    // balance must not force a new gas simulation halfway through the quote.
    async function refreshBnbBalance() {
      if (asset.kind !== 'BNB') throw new Error('bsc_asset_mismatch');
      const previous = balance;
      const started = now();
      if (!previous || loading || previous.revision !== spendRevision || started < previous.started ||
          started - previous.started >= PREFLIGHT_FRESH_MS) return tokenBalance();
      try {
        const value = await config.client.getBnbBalance(from);
        const prior = await previous.token;
        if (balance === previous && value !== prior) {
          balance = { token: Promise.resolve(value), started, revision: previous.revision };
        }
        return value;
      } catch (error) {
        if (balance === previous) balance = undefined;
        throw error;
      }
    }

    function accountReads() {
      const token = tokenBalance();
      if (account?.token === token) return account;
      // The asset balance is the only network gate on Next. Serialize the remaining
      // requests and share them even while the recipient or amount is edited.
      const bnb = asset.kind === 'BNB' ? token : token.then(() => config.client.getBnbBalance(from));
      const reads = {
        started: balance!.started,
        token, bnb,
        gasPrice: bnb.then(() => config.client.getGasPrice()),
      };
      account = reads;
      void Promise.all([reads.token, reads.bnb, reads.gasPrice]).catch(() => {
        if (account === reads) account = undefined;
      });
      return reads;
    }

    function getQuote(recipient: string, amount: string): Promise<BscSendQuote> {
      const to = config.core.toChecksumAddress(recipient);
      const key = to + ':' + (kind === 'BNB' ? config.core.parseBnb(amount) : config.core.parseBscUsdt(amount));
      const reads = accountReads();
      if (draft?.key === key && draft.reads === reads) return draft.result;
      const result = queue.then(async () => {
        if (draft?.key !== key || draft.reads !== reads) throw new Error('bsc_quote_expired');
        const quote = await buildQuote({ walletId, from, recipient: to, amount, asset: kind }, reads,
          (quote, balances) => checked.set(quote, { quote, balances }));
        until.set(quote, reads.started + PREFLIGHT_FRESH_MS);
        directQuotes.set(quote, async () => {
          const current = await getQuote(to, amount);
          const proof = checked.get(current);
          if (!proof || account !== draft?.reads || balance?.revision !== spendRevision ||
              !balance || balance.token !== account?.token || now() < balance.started ||
              now() >= (until.get(current) ?? 0)) throw new Error('bsc_quote_expired');
          return proof;
        });
        return quote;
      });
      queue = result.then(() => undefined, () => undefined);
      draft = { key, reads, result };
      void result.catch(() => { if (draft?.result === result) draft = undefined; });
      return result;
    }
    return {
      warm: tokenBalance, tokenBalance, getQuote, refreshBnbBalance,
      expiresAt: (quote: BscSendQuote) => until.get(quote) ?? 0,
      remaining: () => balance && balance.revision === spendRevision && now() >= balance.started
        ? Math.max(0, balance.started + PREFLIGHT_FRESH_MS - now()) : 0,
    };
  }

  async function buildQuote(request: PrepareBscSendRequest, reads?: AccountReads,
    remember?: (quote: BscSendQuote, balances: CheckedDirectQuote['balances']) => void,
  ): Promise<BscSendQuote> {
    assertSendEnabled(flags, config.client.chainId);
    const asset = resolveAsset(request.asset);
    const from = config.core.toChecksumAddress(request.from);
    const recipient = config.core.toChecksumAddress(request.recipient);
    if (!request.walletId.trim()) throw new Error('bsc_wallet_id_required');
    if (from === recipient) throw new Error('bsc_self_send_not_allowed');
    const amountBaseUnits = asset.kind === 'BNB'
      ? config.core.parseBnb(request.amount)
      : config.core.parseBscUsdt(request.amount);
    const { nonce, fee, balances } = await checkTransfer(asset, from, recipient, amountBaseUnits, reads);
    const prepared = prepareTransaction(asset, from, recipient, amountBaseUnits, nonce, fee);
    assertCurrentBalances(asset, prepared, balances, amountBaseUnits);
    const createdAtMs = now();
    const quoteFields = {
      chainId: config.client.chainId,
      walletId: request.walletId,
      asset,
      from,
      recipient,
      amountBaseUnits,
      nonce,
      fee,
      createdAtMs,
    } as const;
    const quote = Object.freeze({ id: quoteId(quoteFields), ...quoteFields });
    remember?.(quote, balances);
    return quote;
  }

  async function executeConfirmedQuote(
    quote: BscSendQuote,
    withAuthorizedSigner: WithAuthorizedBscSigner,
    context: BscSendContext = {},
  ): Promise<StoredBscTransaction> {
    assertSendEnabled(flags, config.client.chainId);
    if (context.energyOrderId !== undefined
      && !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(context.energyOrderId)) {
      throw new Error('bsc_energy_order_id_invalid');
    }
    if (context.energyExpiresAt !== undefined && (!context.energyOrderId || !context.beforeEnergyPayment ||
        !Number.isSafeInteger(context.energyExpiresAt) || context.energyExpiresAt <= now() + 3000 ||
        context.energyExpiresAt > now() + 300_000)) throw new Error('energy_not_submitted');
    // Only exact objects issued by a direct-send preflight can be refreshed this way.
    const freshQuote = context.energyOrderId === undefined ? directQuotes.get(quote) : undefined;
    validateQuote(quote, now(), !!freshQuote);
    const finished = completed.get(quote.id);
    if (finished) return finished;
    const active = inFlight.get(quote.id);
    if (active) return active;
    if (consumed.has(quote.id)) throw new Error('bsc_send_quote_consumed');

    const operation = nonceCoordinator.runExclusive(quote.from, async () => {
      validateQuote(quote, now(), !!freshQuote);
      const direct = freshQuote ? await freshQuote() : undefined;
      const current = direct ? direct.quote
        : await checkTransfer(quote.asset, quote.from, quote.recipient, quote.amountBaseUnits);
      if ('id' in current) {
        validateQuote(current, now());
        if (now() - quote.createdAtMs > QUOTE_LIFETIME_MS) {
          context.onRequote?.(current);
          throw new Error('bsc_quote_expired');
        }
      }
      const { nonce, fee: currentFee } = current;
      if (nonce !== quote.nonce || currentFee.maximumFee > quote.fee.maximumFee) {
        if ('id' in current) context.onRequote?.(current);
        throw new Error(nonce !== quote.nonce ? 'bsc_nonce_changed_requote_required' : 'bsc_fee_changed_requote_required');
      }
      const prepared = prepareTransaction(quote.asset, quote.from, quote.recipient, quote.amountBaseUnits, nonce, currentFee);
      const balances = 'balances' in current ? current.balances : direct?.balances;
      if (!balances) throw new Error('bsc_balance_unavailable');
      assertCurrentBalances(quote.asset, prepared, balances, quote.amountBaseUnits);

      let rawTransaction = '';
      let lockedHash: string | undefined;
      try {
        rawTransaction = await withAuthorizedSigner(quote.from, (signer) => (
          config.core.signPreparedTransaction(prepared, signer)
        ));
        const decoded = config.core.decodeAndVerifySignedTransaction(rawTransaction, prepared);
        if (!decoded.hash) throw new Error('bsc_signed_transaction_hash_missing');
        const payment = {
          hash: decoded.hash,
          chainId: quote.chainId,
          walletId: quote.walletId,
          asset: quote.asset.kind,
          from: quote.from,
          to: quote.recipient,
          amountBaseUnits: quote.amountBaseUnits.toString(),
          maximumFeeWei: currentFee.maximumFee.toString(),
          gasLimit: currentFee.gasLimit.toString(),
          gasPriceWei: currentFee.gasPrice.toString(),
          nonce: quote.nonce,
          energyOrderId: context.energyOrderId,
          ...(context.energyExpiresAt !== undefined ? { energyExpiresAt:context.energyExpiresAt } : {}),
          submissionState: 'submitting' as const,
        };
        let retry: StoredBscTransaction | undefined;
        if (quote.chainId === 56 && context.energyExpiresAt !== undefined) {
          const key = decoded.hash.toLowerCase();
          if (submittingFees.has(key)) throw new Error('bsc_energy_payment_busy');
          lockedHash = key;
          submittingFees.add(key);
          await pendingChecks.get(key);
          const rows = (await listStoredBscTransactions()).filter(row => row.hash.toLowerCase() === key);
          if (rows.length) {
            const old = rows[0];
            if (rows.length !== 1 || !old.energyOrderId || !context.verifyExpiredEnergyOrder ||
                !matchesUnseenEnergyFee(old, payment, now())) throw new Error('bsc_transaction_hash_conflict');
            // An RPC failure is not evidence of absence. Only collisions need
            // extra reads. The new handoff still has to reserve this exact hash.
            const [expired, tx, receipt] = await Promise.all([
              context.verifyExpiredEnergyOrder(old.energyOrderId),
              config.client.request('eth_getTransactionByHash', [old.hash]),
              config.client.request('eth_getTransactionReceipt', [old.hash]),
            ]);
            if (expired !== true || tx !== null || receipt !== null ||
                !matchesUnseenEnergyFee(old, payment, now())) throw new Error('bsc_energy_retry_unverified');
            retry = old;
          }
        }
        if (context.energyOrderId) await context.beforeEnergyPayment?.(decoded.hash);
        rememberBounded(consumed, quote.id);
        let stored: StoredBscTransaction;
        try {
          await storeSignedBscTransaction(decoded.hash, rawTransaction);
          try {
            stored = await storePendingBscTransaction(payment, retry);
          } catch (error) {
            if (!retry) await deleteSignedBscTransaction(decoded.hash).catch(() => undefined);
            throw error;
          }
        } catch (error) {
          if (context.energyExpiresAt !== undefined) throw new Error('energy_not_submitted');
          throw error;
        }
        const networkSeen = await broadcastUntilVisible(rawTransaction, stored.hash, context.onProgress, context.energyExpiresAt);
        if (!networkSeen) {
          rememberBounded(completed, quote.id, stored);
          if (context.energyOrderId) throw new Error('bsc_broadcast_status_unknown');
          return stored;
        }
        const visible = await markStoredBscTransactionNetworkSeen(stored.hash);
        await deleteSignedBscTransaction(stored.hash).catch(() => undefined);
        context.onProgress?.('confirming');
        const confirmed = await waitForFirstConfirmation(visible);
        rememberBounded(completed, quote.id, confirmed);
        return confirmed;
      } finally {
        if (lockedHash) submittingFees.delete(lockedHash);
        if (rawTransaction) spendRevision++;
        // JavaScript strings cannot be zeroed, but dropping the last local
        // reference promptly avoids retaining signed bytes in this service.
        rawTransaction = '';
      }
    });
    inFlight.set(quote.id, operation);
    try {
      return await operation;
    } finally {
      inFlight.delete(quote.id);
    }
  }

  async function replacePendingTransaction(
    request: ReplacePendingBscRequest,
    withAuthorizedSigner: WithAuthorizedBscSigner,
  ): Promise<StoredBscTransaction> {
    assertSendEnabled(flags, config.client.chainId);
    const key = request.hash.trim().toLowerCase();
    if (!/^0x[0-9a-f]{64}$/.test(key)) throw new Error('bsc_replacement_hash_invalid');
    if (!request.walletId.trim()) throw new Error('bsc_wallet_id_required');
    const active = replacements.get(key);
    if (active) return active;

    const operation = (async () => {
      const transactions = await listStoredBscTransactions(request.walletId);
      const original = transactions.find((item) => item.hash.toLowerCase() === key);
      if (!original || original.status !== 'pending') throw new Error('bsc_replacement_not_pending');
      // A replacement would have a different hash from the authorized handoff.
      if (original.energyOrderId && request.mode === 'speed-up') throw new Error('bsc_energy_payment_locked');
      if (original.chainId !== config.client.chainId) throw new Error('bsc_replacement_wrong_chain');
      if (transactions.some((item) => (
        item.hash.toLowerCase() !== key
        && item.status === 'pending'
        && item.chainId === original.chainId
        && item.from.toLowerCase() === original.from.toLowerCase()
        && item.nonce === original.nonce
      ))) throw new Error('bsc_replacement_already_pending');

      return nonceCoordinator.runExclusive(original.from, async () => {
        const asset = resolveAsset(original.asset);
        const from = config.core.toChecksumAddress(original.from);
        const recipient = config.core.toChecksumAddress(original.to);
        const amount = BigInt(original.amountBaseUnits);
        const previousFee = await loadOriginalFee(original, asset, from, recipient, amount);
        const networkGasPrice = await config.client.getGasPrice();
        const bumpedGasPrice = ceilDivide(previousFee.gasPrice * REPLACEMENT_GAS_BUMP_BPS, 10_000n);
        const gasPrice = networkGasPrice > bumpedGasPrice ? networkGasPrice : bumpedGasPrice;
        const gasLimit = request.mode === 'cancel' ? CANCEL_GAS_LIMIT : previousFee.gasLimit;
        const fee = replacementFee(gasLimit, gasPrice);
        if (fee.gasPrice > feeGuard.maximumGasPriceWei) throw new Error('bsc_gas_price_limit_exceeded');
        if (fee.maximumFee > feeGuard.maximumFeeWei) throw new Error('bsc_fee_limit_exceeded');

        const replacementAsset: BscSendAsset = request.mode === 'cancel'
          ? Object.freeze({ kind: 'BNB' as const })
          : asset;
        const replacementRecipient = request.mode === 'cancel' ? from : recipient;
        const replacementAmount = request.mode === 'cancel' ? 0n : amount;
        const prepared: PreparedTransaction = request.mode === 'cancel'
          ? Object.freeze({
              chainId: config.client.chainId,
              from,
              to: from,
              value: 0n,
              data: '0x',
              nonce: original.nonce,
              gasLimit: fee.gasLimit,
              fee: { type: 'legacy' as const, gasPrice: fee.gasPrice },
            })
          : prepareTransaction(
              replacementAsset,
              from,
              replacementRecipient,
              replacementAmount,
              original.nonce,
              fee,
            );
        const balances = await readBalances(replacementAsset, from);
        assertCurrentBalances(replacementAsset, prepared, balances, replacementAmount);

        let rawTransaction = '';
        try {
          rawTransaction = await withAuthorizedSigner(from, (signer) => (
            config.core.signPreparedTransaction(prepared, signer)
          ));
          const decoded = config.core.decodeAndVerifySignedTransaction(rawTransaction, prepared);
          if (!decoded.hash) throw new Error('bsc_signed_transaction_hash_missing');
          await storeSignedBscTransaction(decoded.hash, rawTransaction);
          let stored: StoredBscTransaction;
          try {
            stored = await storePendingBscTransaction({
              hash: decoded.hash,
              chainId: original.chainId,
              walletId: original.walletId,
              asset: replacementAsset.kind,
              from,
              to: replacementRecipient,
              amountBaseUnits: replacementAmount.toString(),
              maximumFeeWei: fee.maximumFee.toString(),
              gasLimit: fee.gasLimit.toString(),
              gasPriceWei: fee.gasPrice.toString(),
              nonce: original.nonce,
              ...(request.mode === 'speed-up' && original.energyOrderId
                ? { energyOrderId: original.energyOrderId }
                : {}),
              submissionState: 'submitting',
            });
          } catch (error) {
            await deleteSignedBscTransaction(decoded.hash).catch(() => undefined);
            throw error;
          }
          if (!await broadcastUntilVisible(rawTransaction, stored.hash)) {
            throw new Error('bsc_broadcast_status_unknown');
          }
          const visible = await markStoredBscTransactionNetworkSeen(stored.hash);
          await deleteSignedBscTransaction(stored.hash).catch(() => undefined);
          await updateStoredBscTransaction(original.hash, {
            status: 'replaced',
            replacementHash: stored.hash,
          }).catch(() => undefined);
          return waitForFirstConfirmation(visible);
        } finally {
          if (rawTransaction) spendRevision++;
          rawTransaction = '';
        }
      });
    })();
    replacements.set(key, operation);
    try {
      return await operation;
    } finally {
      replacements.delete(key);
    }
  }

  async function resumePending(walletId?: string): Promise<void> {
    assertBscEnabled(flags);
    const transactions = await listStoredBscTransactions(walletId);
    await Promise.allSettled(transactions.map((transaction) => checkPendingOnce(transaction)));
  }

  async function checkPendingOnce(transaction: StoredBscTransaction): Promise<void> {
    if (transaction.status !== 'pending' || transaction.chainId !== config.client.chainId) return;
    const key = transaction.hash.toLowerCase();
    if (submittingFees.has(key)) return;
    const active = pendingChecks.get(key);
    if (active) return active;
    const operation = (async () => {
      let current = transaction;
      if (transaction.chainId === 56 && transaction.energyOrderId && transaction.submissionState === 'submitting') {
        // The snapshot may predate a completed retry. Never erase its new signed bytes.
        const latest = (await listStoredBscTransactions(transaction.walletId)).find(row => row.hash.toLowerCase() === key);
        if (!latest || latest.status !== 'pending' || latest.energyOrderId !== transaction.energyOrderId ||
            latest.energyExpiresAt !== transaction.energyExpiresAt) return;
        current = latest;
      }
      if (current.submissionState === 'submitting') {
        let visible = await transactionIsVisible(current.hash);
        if (!visible && current.energyOrderId && (current.energyExpiresAt === undefined ||
            now() + 3000 >= current.energyExpiresAt)) {
          // No fresh payment after expiry, even for records written before the upgrade.
          // Keep the hash for read-only reconciliation if an earlier RPC succeeded.
          if (current.energyExpiresAt !== undefined) await deleteSignedBscTransaction(current.hash).catch(() => undefined);
          return;
        }
        if (!visible) {
          const rawTransaction = await loadSignedBscTransaction(current.hash);
          if (rawTransaction) {
            try {
              if (current.energyExpiresAt !== undefined && now()+3000 >= current.energyExpiresAt) return;
              const broadcastHash = await config.client.broadcastSignedTransaction(rawTransaction);
              if (broadcastHash.toLowerCase() !== current.hash.toLowerCase()) {
                throw new Error('bsc_broadcast_hash_mismatch');
              }
            } catch (error) {
              if (error instanceof Error && error.message === 'bsc_broadcast_hash_mismatch') throw error;
            }
            visible = await transactionIsVisible(current.hash);
          }
        }
        if (!visible) return;
        spendRevision++;
        current = await markStoredBscTransactionNetworkSeen(current.hash);
        await deleteSignedBscTransaction(current.hash).catch(() => undefined);
      }
      await updateFromFirstReceipt(current);
    })();
    pendingChecks.set(key, operation);
    try {
      await operation;
    } finally {
      pendingChecks.delete(key);
    }
  }

  async function broadcastUntilVisible(
    rawTransaction: string,
    expectedHash: string,
    onProgress?: (progress: BscSendProgress) => void,
    deadline?: number,
  ): Promise<boolean> {
    onProgress?.('broadcasting');
    for (let attempt = 0; attempt < BROADCAST_ATTEMPTS; attempt += 1) {
      if (await transactionIsVisible(expectedHash)) return true;
      if (deadline !== undefined && now()+3000 >= deadline) {
        await deleteSignedBscTransaction(expectedHash).catch(() => undefined);
        return false;
      }
      try {
        const broadcastHash = await config.client.broadcastSignedTransaction(rawTransaction);
        if (broadcastHash.toLowerCase() !== expectedHash.toLowerCase()) {
          throw new Error('bsc_broadcast_hash_mismatch');
        }
      } catch (error) {
        if (error instanceof Error && error.message === 'bsc_broadcast_hash_mismatch') throw error;
      }
      if (await transactionIsVisible(expectedHash)) return true;
      if (attempt + 1 < BROADCAST_ATTEMPTS) await delay(BROADCAST_RETRY_DELAY_MS);
    }
    return false;
  }

  async function transactionIsVisible(hash: string): Promise<boolean> {
    try {
      const value = await config.client.request('eth_getTransactionByHash', [hash]);
      if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
      const returnedHash = (value as Record<string, unknown>).hash;
      return typeof returnedHash === 'string' && returnedHash.toLowerCase() === hash.toLowerCase();
    } catch {
      return false;
    }
  }

  async function waitForFirstConfirmation(transaction: StoredBscTransaction): Promise<StoredBscTransaction> {
    try {
      const receipt = await config.client.waitForTransactionReceipt(transaction.hash, {
        confirmations: 1,
        timeoutMs: FIRST_CONFIRMATION_TIMEOUT_MS,
        pollIntervalMs: FIRST_CONFIRMATION_POLL_MS,
      });
      return await updateStoredBscTransaction(transaction.hash, {
        status: 'confirmed',
        blockNumber: receipt.blockNumber.toString(),
      });
    } catch (error) {
      if (error instanceof config.core.BscError && error.code === 'TRANSACTION_REVERTED') {
        await updateStoredBscTransaction(transaction.hash, {
          status: 'failed',
          failureCode: 'TRANSACTION_REVERTED',
        });
        throw error;
      }
      return transaction;
    }
  }

  async function updateFromFirstReceipt(transaction: StoredBscTransaction): Promise<void> {
    let value: unknown;
    try {
      value = await config.client.request('eth_getTransactionReceipt', [transaction.hash]);
    } catch {
      return;
    }
    if (value === null) return;
    if (!value || typeof value !== 'object' || Array.isArray(value)) return;
    const receipt = value as Record<string, unknown>;
    if (typeof receipt.transactionHash !== 'string'
      || receipt.transactionHash.toLowerCase() !== transaction.hash.toLowerCase()) return;
    try {
      const status = config.core.parseRpcQuantity(receipt.status);
      const blockNumber = config.core.parseRpcQuantity(receipt.blockNumber);
      if (status === 1n) {
        await updateStoredBscTransaction(transaction.hash, {
          status: 'confirmed',
          blockNumber: blockNumber.toString(),
        });
      } else if (status === 0n) {
        await updateStoredBscTransaction(transaction.hash, {
          status: 'failed',
          blockNumber: blockNumber.toString(),
          failureCode: 'TRANSACTION_REVERTED',
        });
      }
    } catch {
      // Malformed and temporary RPC results remain pending for a later pass.
    }
  }

  async function checkTransfer(asset: BscSendAsset, from: string, recipient: string, amount: bigint, reads?: AccountReads) {
    const tokenBalances = asset.kind === 'USDT_BEP20'
      ? await checkTokenBalancesBeforeEstimation(asset, from, amount, reads)
      : undefined;
    if (reads) {
      await reads.gasPrice;
      const nonce = await config.client.getPendingNonce(from);
      const fee = await estimateFee(asset, from, recipient, amount, reads);
      return { nonce, fee, balances: tokenBalances ?? { bnb: await reads.bnb } };
    }
    const [nonce, fee, balances] = await Promise.all([
      config.client.getPendingNonce(from),
      estimateFee(asset, from, recipient, amount, reads),
      tokenBalances ?? readBalances(asset, from),
    ]);
    return { nonce, fee, balances };
  }

  async function estimateFee(
    asset: BscSendAsset,
    from: string,
    recipient: string,
    amount: bigint,
    reads?: AccountReads,
  ): Promise<FeeEstimate> {
    try {
      return await (asset.kind === 'BNB'
        ? config.core.estimateBnbTransfer(reads ? feeClientWithPrice(reads.gasPrice) : config.client, { from, to: recipient, value: amount }, feeGuard)
        : config.core.estimateTokenTransfer(reads ? feeClientWithPrice(reads.gasPrice) : config.client, {
            from,
            recipient,
            token: asset.token,
            amount,
          }, feeGuard));
    } catch (error) {
      if (error instanceof config.core.BscError) throw error;
      throw new Error('bsc_fee_estimation_failed');
    }
  }

  async function readBalances(asset: BscSendAsset, from: string, reads?: AccountReads): Promise<Readonly<{
    bnb: bigint;
    token?: bigint;
  }>> {
    try {
      if (asset.kind === 'BNB') return { bnb: await config.client.getBnbBalance(from) };
      const [bnb, token] = await Promise.all([
        reads?.bnb ?? config.client.getBnbBalance(from),
        reads?.token ?? config.client.getTokenBalance(from, asset.token),
      ]);
      return { bnb, token };
    } catch {
      throw new Error('bsc_balance_unavailable');
    }
  }

  // Reuse the gas price while keeping simulation and the core's fee guards on the real client.
  function feeClientWithPrice(price: Promise<bigint>): BscReadClient {
    return new Proxy(config.client, {
      get(client, key) {
        if (key === 'getGasPrice') return () => price;
        const value = Reflect.get(client, key, client);
        return typeof value === 'function' ? value.bind(client) : value;
      },
    });
  }

  async function checkTokenBalancesBeforeEstimation(asset: BscSendAsset, from: string, amount: bigint, reads?: AccountReads) {
    if (amount <= 0n) throw new config.core.BscError('INVALID_AMOUNT', 'Token amount must be greater than zero');
    const balances = await readBalances(asset, from, reads);
    // A node can reject simulation/estimation before assertBalances is reached.
    // Report known balance failures first instead of disguising them as RPC errors.
    if (balances.token === undefined || balances.token < amount) {
      throw new config.core.BscError('INSUFFICIENT_TOKEN', 'Token balance is insufficient');
    }
    if (balances.bnb === 0n) {
      throw new config.core.BscError('INSUFFICIENT_BNB', 'BNB balance cannot cover the network fee');
    }
    return balances;
  }

  function prepareTransaction(
    asset: BscSendAsset,
    from: string,
    recipient: string,
    amount: bigint,
    nonce: number,
    fee: FeeEstimate,
  ): PreparedTransaction {
    const common = {
      chainId: config.client.chainId,
      from,
      nonce,
      gasLimit: fee.gasLimit,
      fee: { type: 'legacy' as const, gasPrice: fee.gasPrice },
    };
    return asset.kind === 'BNB'
      ? config.core.prepareBnbTransfer({ ...common, to: recipient, value: amount })
      : config.core.prepareTokenTransfer({ ...common, token: asset.token, recipient, amount });
  }

  function assertCurrentBalances(
    asset: BscSendAsset,
    prepared: PreparedTransaction,
    balances: Readonly<{ bnb: bigint; token?: bigint }>,
    amount: bigint,
  ): void {
    config.core.assertBalances({
      prepared,
      bnbBalance: balances.bnb,
      maximumAllowedFee: feeGuard.maximumFeeWei,
      ...(asset.kind === 'USDT_BEP20' ? { tokenBalance: balances.token, tokenAmount: amount } : {}),
    });
  }

  function validateQuote(quote: BscSendQuote, currentTimeMs: number, willRefresh = false): void {
    if (quote.chainId !== config.client.chainId) throw new Error('bsc_quote_wrong_chain');
    if (
      !Number.isSafeInteger(quote.createdAtMs)
      || currentTimeMs < quote.createdAtMs
      || (!willRefresh && currentTimeMs > quote.createdAtMs + QUOTE_LIFETIME_MS)
    ) {
      throw new Error('bsc_quote_expired');
    }
    if (quote.id !== quoteId(quote)) throw new Error('bsc_quote_tampered');
    if (quote.asset.kind === 'USDT_BEP20') {
      const approved = config.usdtToken;
      if (
        !approved
        || quote.asset.token.chainId !== quote.chainId
        || quote.asset.token.chainId !== approved.chainId
        || quote.asset.token.address !== approved.address
        || quote.asset.token.decimals !== approved.decimals
        || quote.asset.token.transferSelector !== approved.transferSelector
      ) throw new Error('bsc_quote_unapproved_token');
    }
  }

  function resolveAsset(asset: PrepareBscSendRequest['asset']): BscSendAsset {
    if (asset === 'BNB') return Object.freeze({ kind: 'BNB' });
    const token = config.usdtToken;
    if (!token || token.chainId !== config.client.chainId) throw new Error('bsc_usdt_not_configured');
    return Object.freeze({ kind: 'USDT_BEP20', token });
  }

  async function loadOriginalFee(
    transaction: StoredBscTransaction,
    asset: BscSendAsset,
    from: string,
    recipient: string,
    amount: bigint,
  ): Promise<Readonly<{ gasLimit: bigint; gasPrice: bigint }>> {
    if (transaction.gasLimit && transaction.gasPriceWei) {
      return { gasLimit: BigInt(transaction.gasLimit), gasPrice: BigInt(transaction.gasPriceWei) };
    }
    const value = await config.client.request('eth_getTransactionByHash', [transaction.hash]);
    if (!value || typeof value !== 'object' || Array.isArray(value)) {
      throw new Error('bsc_replacement_transaction_unavailable');
    }
    const rpc = value as Record<string, unknown>;
    if (rpc.blockNumber !== null && rpc.blockNumber !== undefined) {
      throw new Error('bsc_replacement_already_confirmed');
    }
    const rpcFrom = config.core.toChecksumAddress(String(rpc.from ?? ''));
    const rpcTo = config.core.toChecksumAddress(String(rpc.to ?? ''));
    const rpcNonce = Number(config.core.parseRpcQuantity(rpc.nonce));
    const gasLimit = config.core.parseRpcQuantity(rpc.gas);
    const gasPrice = config.core.parseRpcQuantity(rpc.gasPrice);
    const expected = prepareTransaction(
      asset,
      from,
      recipient,
      amount,
      transaction.nonce,
      replacementFee(gasLimit, gasPrice),
    );
    const rpcValue = config.core.parseRpcQuantity(rpc.value);
    const rpcData = String(rpc.input ?? rpc.data ?? '').toLowerCase();
    if (
      rpcFrom !== from
      || rpcTo !== expected.to
      || rpcNonce !== transaction.nonce
      || rpcValue !== expected.value
      || rpcData !== expected.data.toLowerCase()
    ) throw new Error('bsc_replacement_transaction_mismatch');
    return { gasLimit, gasPrice };
  }

  return Object.freeze({
    prepareQuote: (request: PrepareBscSendRequest) => buildQuote(request),
    createBep20Preflight: (id: string, sender: string) => createDirectPreflight(id, sender, 'USDT_BEP20'),
    createBnbPreflight: (id: string, sender: string) => createDirectPreflight(id, sender, 'BNB'),
    executeConfirmedQuote,
    replacePendingTransaction,
    resumePending,
  });
}

function replacementFee(gasLimit: bigint, gasPrice: bigint): FeeEstimate {
  if (gasLimit <= 0n || gasPrice <= 0n) throw new Error('bsc_replacement_fee_invalid');
  return Object.freeze({
    estimatedGas: gasLimit,
    gasLimit,
    gasPrice,
    maximumFee: gasLimit * gasPrice,
  });
}

function ceilDivide(value: bigint, divisor: bigint): bigint {
  return (value + divisor - 1n) / divisor;
}

function delay(milliseconds: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}

function rememberBounded<T>(collection: Map<string, T>, key: string, value: T): void;
function rememberBounded(collection: Set<string>, key: string): void;
function rememberBounded<T>(collection: Map<string, T> | Set<string>, key: string, value?: T): void {
  if (collection instanceof Map) collection.set(key, value as T);
  else collection.add(key);
  while (collection.size > MAX_REMEMBERED_QUOTES) {
    const oldest = collection.keys().next().value as string | undefined;
    if (oldest === undefined) break;
    collection.delete(oldest);
  }
}

function quoteId(quote: Omit<BscSendQuote, 'id'>): string {
  const token = quote.asset.kind === 'USDT_BEP20' ? quote.asset.token.address.toLowerCase() : '-';
  return [
    quote.chainId,
    quote.walletId,
    quote.from.toLowerCase(),
    quote.nonce,
    quote.asset.kind,
    token,
    quote.recipient.toLowerCase(),
    quote.amountBaseUnits,
    quote.fee.estimatedGas,
    quote.fee.gasLimit,
    quote.fee.gasPrice,
    quote.fee.maximumFee,
    quote.createdAtMs,
  ].join(':');
}

function assertBscEnabled(flags: BscFeatureFlags): void {
  if (!flags.enabled) throw new Error('bsc_feature_disabled');
}

function assertSendEnabled(flags: BscFeatureFlags, chainId: 56 | 97): void {
  assertBscEnabled(flags);
  if (!flags.sendEnabled) throw new Error('bsc_send_disabled');
  if (chainId === 56 && !flags.mainnetSendEnabled) throw new Error('bsc_mainnet_send_disabled');
}
