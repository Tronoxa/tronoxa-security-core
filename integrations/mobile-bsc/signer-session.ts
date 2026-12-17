import { Signature, Transaction, getAddress, recoverAddress } from 'ethers';
import type { TransactionSigner } from '@tronoxa/bsc-core';
import type { WalletAccount } from '../wallet/types';
import type { TronoxaBscCore } from './adapter';
import { walletRuntime, type WalletSigner } from '../wallet/native-runtime';

export async function withAuthorizedBscSigner<T>(
  core: TronoxaBscCore, wallet: WalletAccount, signer: WalletSigner,
  operation: (signer: TransactionSigner) => Promise<T>,
): Promise<T> {
  if (wallet.isWatchOnly || wallet.type === 'watch_only' || wallet.id !== signer.walletId) throw new Error('bsc_watch_only_cannot_sign');
  if (!wallet.networkAddresses?.bsc) throw new Error('bsc_address_not_provisioned');
  const expected = core.toChecksumAddress(wallet.networkAddresses.bsc);
  return operation({
    getAddress: async () => expected,
    async signTransaction(request) {
      const { from, ...fields } = request;
      if (from && getAddress(String(from)) !== expected) throw new Error('bsc_signer_address_mismatch');
      const tx = Transaction.from(fields as Parameters<typeof Transaction.from>[0]);
      if (tx.signature) throw new Error('bsc_already_signed');
      const raw = await walletRuntime().reviewAndSign(wallet.id, 'bscTransaction', tx.chainId.toString(),
        tx.unsignedSerialized.slice(2), signer.reason);
      if (!/^[0-9a-f]{128}0[01]$/i.test(raw)) throw new Error('bsc_signature_invalid');
      tx.signature = Signature.from('0x' + raw);
      if (recoverAddress(tx.unsignedHash, tx.signature) !== expected) throw new Error('bsc_signer_address_mismatch');
      signer.onSigned?.();
      return tx.serialized;
    },
  });
}
