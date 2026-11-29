/**
 * 把仓库里 data/ 下的联调资料转换成网关的规范输入。
 *
 * 资料里的 "unit" 与 "reader" 是设备实体的登记信息；
 * 这里只是改名，不改变任何资格边界。
 */

export function rolesFromTraining(training) {
  if (training === null || typeof training !== 'object') throw new Error('缺少课程资料');
  const presenters = [];
  const guards = [];
  for (const [index, role] of (training.roles ?? []).entries()) {
    if (role.role === 'presenter') {
      presenters.push({
        roleId: `presenter-${role.person}-${index}`,
        person: role.person,
        site: role.site,
        substitution: role.substitution ?? null,
        courses: role.substitution ? [role.substitution] : [],
      });
    } else if (role.role === 'guard') {
      guards.push({
        roleId: `guard-${role.person}-${role.site}-${index}`,
        person: role.person,
        site: role.site,
        units: role.units ?? [],
      });
    } else {
      throw new Error(`未知的课程角色 ${role.role}`);
    }
  }
  return {
    course: training.course,
    site: training.site,
    requiredModes: training.required_modes ?? ['prepare'],
    presenters,
    guards,
  };
}

export function unitsFromFixture(units) {
  if (units === null || typeof units !== 'object') throw new Error('缺少设备资料');
  return (units.registry ?? []).map((unit) => ({
    unitId: unit.unit,
    model: unit.model,
    site: unit.site,
    reader: unit.reader,
  }));
}

export function reportsFromFixture(units) {
  return (units.reports ?? []).map((report) => ({...report}));
}
