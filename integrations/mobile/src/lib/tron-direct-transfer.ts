import { TronWeb } from 'tronweb';
import type { Trc20TransferQuote, TrxTransferQuote } from './api';
import { noteChainReachable } from './backend-availability';
import { directTronNode, secondaryTronNode } from './tron-nodes';

const SUN = 1_000_000;

class RpcTransportError extends Error {}

async function post(node: string, method: string, body: object) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 5_000);
  try {
    let response: Response;
    try {
      response = await fetch(node + '/wallet/' + method, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body), signal: controller.signal,
      });
    } catch {
      throw new RpcTransportError('TRON node unreachable');
    }
    if ([408, 429, 500, 502, 503, 504].includes(response.status)) throw new RpcTransportError('TRON node busy');
    if (!response.ok) throw new Error('TRON read rejected');
    const data = await response.json();
    if (data === null || typeof data !== 'object' || Array.isArray(data) || data.Error ||
        data.error || data.code || data.result?.result === false) throw new Error('Invalid TRON response');
    return data;
  } finally {
    clearTimeout(timeout);
  }
}

async function walletRead(method: string, body: object) {
  const primary = directTronNode();
  try {
    return await post(primary, method, body);
  } catch (error) {
    const fallback = secondaryTronNode(primary);
    if (!(error instanceof RpcTransportError) || !fallback) throw error;
    return post(fallback, method, body);
  }
}

function nonnegative(value: unknown): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) throw new Error('Invalid TRON quantity');
  return value;
}

function abiAddress(address: string) {
  if (!TronWeb.isAddress(address)) throw new Error('Invalid TRON address');
  return TronWeb.address.toHex(address).slice(2).padStart(64, '0');
}

function account(address: string) {
  return walletRead('getaccount', { address, visible: true }).then((record) => {
    if (Object.keys(record).length === 0) return { active: false, balance: 0 };
    if (record.address !== address) throw new Error('Unexpected TRON account');
    return { active: true, balance: nonnegative(record.balance ?? 0) };
  });
}

export function amountUnits(amount: string, decimals: number) {
  if (!Number.isInteger(decimals) || decimals < 0 || decimals > 30 || !/^\d+(?:\.\d*)?$/.test(amount)) {
    throw new Error('Invalid transfer amount');
  }
  const [whole, fraction = ''] = amount.split('.');
  if (fraction.length > decimals) throw new Error('Invalid transfer precision');
  return BigInt(whole + fraction.padEnd(decimals, '0'));
}

export function coversAmount(raw: string | null, amount: string, decimals: number) {
  if (raw === null) return false;
  try { return BigInt(raw) >= amountUnits(amount, decimals); } catch { return false; }
}

export async function readDirectBalanceRaw(address: string, contract?: string): Promise<string> {
  let raw: string;
  if (contract) {
    const result = await walletRead('triggerconstantcontract', {
      owner_address: address, contract_address: contract, function_selector: 'balanceOf(address)',
      parameter: abiAddress(address), visible: true,
    });
    const hex = result.constant_result?.[0];
    if (!simulationSucceeded(result) || typeof hex !== 'string' || !/^[\da-fA-F]{64}$/.test(hex)) {
      throw new Error('Invalid TRC20 balance');
    }
    raw = BigInt('0x' + hex).toString();
  } else {
    raw = String((await account(address)).balance);
  }
  noteChainReachable();
  return raw;
}

export interface DirectTransferInput {
  sender: string;
  recipient: string;
  amount: string;
  contract?: string;
  decimals: number;
  permissionId: number;
}

type DirectEstimate = {
  trxBalance: number;
  assetBalance: number;
  trxQuote: TrxTransferQuote | null;
  trc20Quote: Trc20TransferQuote | null;
};

function simulationSucceeded(result: { result?: { result?: boolean; message?: string }; transaction?: { ret?: { ret?: string }[] } }) {
  return result.result?.result === true && !result.result.message &&
    !result.transaction?.ret?.some((r) => r.ret && r.ret !== 'SUCESS' && r.ret !== 'SUCCESS');
}

async function simulate(input: DirectTransferInput, units: bigint) {
  const { sender, recipient, contract, permissionId } = input;
  if (!contract) {
    // Locally serialize with a current header. A node-side transfer validation of the
    // entire balance would reject MAX before the activation/network fee can be reserved.
    const block = await walletRead('getnowblock', {});
    const timestamp = nonnegative(block.block_header?.raw_data?.timestamp);
    if (typeof block.blockID !== 'string' || !/^[0-9a-f]{64}$/i.test(block.blockID)) throw new Error('Invalid TRON block');
    const client = new TronWeb({ fullHost: directTronNode() });
    const tx = await client.transactionBuilder.sendTrx(recipient, nonnegative(Number(units)), sender, {
      permissionId,
      blockHeader: {
        ref_block_bytes: block.blockID.slice(12, 16), ref_block_hash: block.blockID.slice(16, 32),
        timestamp, expiration: timestamp + 60_000,
      },
    });
    return { raw: tx.raw_data_hex, energy: 0 };
  }
  const result = await walletRead('triggerconstantcontract', {
    owner_address: sender, contract_address: contract, function_selector: 'transfer(address,uint256)',
    parameter: abiAddress(recipient) + units.toString(16).padStart(64, '0'), visible: true,
    fee_limit: 50_000_000, ...(permissionId > 0 ? { Permission_id: permissionId } : {}),
  });
  if (!simulationSucceeded(result) || !result.energy_used ||
      result.constant_result?.[0] === '0'.repeat(64)) {
    throw new Error('TRON transfer simulation failed');
  }
  return { raw: result.transaction?.raw_data_hex, energy: nonnegative(result.energy_used) };
}

export async function readDirectTransfer(input: DirectTransferInput): Promise<DirectEstimate> {
  const { sender, recipient, amount, contract, decimals, permissionId } = input;
  const units = amountUnits(amount, decimals);
  if (units <= 0n) throw new Error('Invalid transfer amount');
  const [senderTrx, tokenRaw, recipientAccount, resources, params, tx] = await Promise.all([
    readDirectBalanceRaw(sender),
    contract ? readDirectBalanceRaw(sender, contract) : null,
    contract ? null : account(recipient),
    walletRead('getaccountresource', { address: sender, visible: true }),
    walletRead('getchainparameters', {}),
    simulate(input, units),
  ]);

  const parameter = (key: string) => {
    const item = params.chainParameter?.find((p: {key: string}) => p.key === key);
    if (!item) throw new Error('Missing TRON fee parameter');
    return nonnegative(item.value ?? 0);
  };
  if (typeof tx.raw !== 'string' || !/^(?:[0-9a-f]{2})+$/i.test(tx.raw)) throw new Error('Missing transaction size');
  // Same signature, protobuf wrapper and result allowance as the server estimator.
  const bandwidthRequired = tx.raw.length / 2 + 3 + 67 + 64;
  const available = (limit: string, used: string) =>
    Math.max(0, nonnegative(resources[limit] ?? 0) - nonnegative(resources[used] ?? 0));
  const free = available('freeNetLimit', 'freeNetUsed');
  const staked = available('NetLimit', 'NetUsed');
  const activating = recipientAccount?.active === false;
  const needsBurn = activating
    ? staked < bandwidthRequired * parameter('getCreateNewAccountBandwidthRate')
    : Math.max(free, staked) < bandwidthRequired;
  const bandwidthToBurn = needsBurn ? bandwidthRequired : 0;
  const bandwidthBurnCostTrx = (activating && needsBurn
    ? parameter('getCreateAccountFee') : bandwidthToBurn * parameter('getTransactionFee')) / SUN;
  const multiSignFeeTrx = permissionId > 0 ? parameter('getMultiSignFee') / SUN : 0;
  const bandwidth = { bandwidthRequired, bandwidthAvailable: free + staked, bandwidthToBurn, bandwidthBurnCostTrx };
  const trxBalance = Number(senderTrx) / SUN;
  if (tokenRaw === null) {
    const accountActivationCostTrx = activating ? parameter('getCreateNewAccountFeeInSystemContract') / SUN : 0;
    return { trxBalance, assetBalance: trxBalance, trc20Quote: null, trxQuote: {
      ...bandwidth, accountActivationCostTrx, multiSignFeeTrx, recipientActivated: recipientAccount!.active,
      estimatedFeeTrx: bandwidthBurnCostTrx + accountActivationCostTrx + multiSignFeeTrx,
    } };
  }
  if (BigInt(tokenRaw) < units) throw new Error('Insufficient token balance');
  const energyAvailable = available('EnergyLimit', 'EnergyUsed');
  const energyToBurn = Math.max(0, tx.energy - energyAvailable);
  const energyBurnCostTrx = energyToBurn * parameter('getEnergyFee') / SUN;
  return { trxBalance, assetBalance: Number(tokenRaw) / 10 ** decimals, trxQuote: null, trc20Quote: {
    ...bandwidth, energyAvailable, energyRequired: tx.energy, energyToBurn, energyBurnCostTrx,
    burnCostTrx: bandwidthBurnCostTrx + energyBurnCostTrx + multiSignFeeTrx,
  } };
}
