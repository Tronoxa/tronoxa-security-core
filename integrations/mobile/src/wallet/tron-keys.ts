import { TronWeb } from 'tronweb';

export function isValidTronAddress(address: string): boolean {
  return TronWeb.isAddress(address);
}
