import { walletRuntime } from '../wallet/native-runtime';
import { BSC_FEATURE_FLAGS } from './feature-flags';
import { loadBscCore } from './adapter';

export async function provisionBscAddress(walletId: string): Promise<string> {
  if (!BSC_FEATURE_FLAGS.enabled) throw new Error('bsc_feature_disabled');
  const core = await loadBscCore();
  const address = await walletRuntime().provisionBscAddress(walletId);
  if (!core.validateBscAddress(address)) throw new Error('bsc_stored_address_invalid');
  return core.toChecksumAddress(address);
}
