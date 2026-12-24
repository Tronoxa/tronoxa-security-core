import { TronWeb, utils, type Types } from 'tronweb';
import { readTronDuringOutage } from '../lib/tron-build-fallback';
import { assertTransactionIntegrity } from '../security/transaction-validation';
import { walletRuntime, type WalletSigner } from './native-runtime';

export async function signNativeTron(transaction: Record<string, any>, signer: WalletSigner,
  permissionId = 0, client?: TronWeb): Promise<Types.SignedTransaction> {
  const snapshot = JSON.parse(JSON.stringify(transaction));
  assertTransactionIntegrity(snapshot);
  const contracts = snapshot.raw_data.contract;
  if (!Array.isArray(contracts) || contracts.length !== 1) throw new Error('transaction_contract_count_invalid');
  const contract = contracts[0];
  if (Number(contract.Permission_id ?? contract.permission_id ?? 0) !== permissionId) {
    throw new Error('transaction_permission_mismatch');
  }
  const signerHex = TronWeb.address.toHex(signer.address).toLowerCase();
  const ownerHex = TronWeb.address.toHex(contract.parameter.value.owner_address).toLowerCase();
  if (permissionId > 0 || ownerHex !== signerHex) {
    if (!client) throw new Error('transaction_permission_unavailable');
    const weight = await readTronDuringOutage(client, client.fullNode.host, (rpc) =>
      rpc.trx.getSignWeight(snapshot, permissionId));
    if (!weight.permission?.keys?.some(key => TronWeb.address.toHex(key.address).toLowerCase() === signerHex)) {
      throw new Error('transaction_signer_not_in_permission');
    }
  }
  const previous: string[] = snapshot.signature ?? [];
  if (!Array.isArray(previous) || previous.some(sig => typeof sig !== 'string' ||
      !/^[0-9a-f]{130}$/i.test(sig) || utils.crypto.ecRecover(snapshot.txID, sig).toLowerCase() === signerHex)) {
    throw new Error('invalid_or_duplicate_signature');
  }
  const reviewId = signer.planId ?? signer.directId;
  const signature = await walletRuntime().reviewAndSign(signer.walletId, 'tronTransaction',
    (process.env.EXPO_PUBLIC_TRON_NETWORK || 'mainnet').toLowerCase(), snapshot.raw_data_hex, signer.reason, ...(reviewId ? [reviewId] as const : []));
  if (!/^[0-9a-f]{130}$/i.test(signature) || utils.crypto.ecRecover(snapshot.txID, signature).toLowerCase() !== signerHex) {
    throw new Error('native_signature_mismatch');
  }
  signer.onSigned?.();
  return { ...snapshot, signature: [...previous, signature] };
}
