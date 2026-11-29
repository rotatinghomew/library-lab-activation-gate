import {Gateway} from './gateway.mjs';
import {rolesFromTraining, unitsFromFixture} from './fixtures.mjs';
import {generateSigningKeypair, keypairFromPrivatePem} from './signing.mjs';
import {Ledger} from './ledger.mjs';

/**
 * 从配置文件构造网关。
 * 设备公钥不在配置里硬编码：设备联调开始时自己登记，换机时重新登记。
 */
export function gatewayFromConfig(config, {gatewayPrivatePem, ledgerPath} = {}) {
  const key = gatewayPrivatePem
    ? keypairFromPrivatePem(gatewayPrivatePem)
    : generateSigningKeypair();
  const ledger = Ledger.open(ledgerPath ?? config.ledgerPath ?? null);
  return new Gateway({
    training: config.training,
    roles: rolesFromTraining(config.training),
    units: unitsFromFixture(config.units),
    gatewayKey: key,
    ledger,
  });
}
