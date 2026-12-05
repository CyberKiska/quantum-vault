// A local plan is an inventory of failure domains, never evidence of actual delivery.
// Identifiers share a namespace across primary, backup, physical and administrative custody.
const domainId = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/u;
const refuse = () => { throw new TypeError('unsafe or unsupported Deep Archive custody plan'); };
function members(object, fields) {
  if (!object || ![Object.prototype, null].includes(Object.getPrototypeOf(object))
    || Reflect.ownKeys(object).length !== fields.length) refuse();
  for (const name of fields) {
    const member = Object.getOwnPropertyDescriptor(object, name);
    if (!member?.enumerable || !Object.hasOwn(member, 'value')) refuse();
  }
}
function list(value, min, max) {
  if (!Array.isArray(value) || Object.getPrototypeOf(value) !== Array.prototype || value.length < min
    || value.length > max || Reflect.ownKeys(value).length !== value.length + 1) refuse();
  for (let i = 0; i < value.length; i++) {
    const member = Object.getOwnPropertyDescriptor(value, i);
    if (!member?.enumerable || !Object.hasOwn(member, 'value')) refuse();
  }
  return value;
}

export function validateDeepArchiveCustodyPlan(plan) {
  members(plan, ['threshold', 'coordinates']);
  const { threshold } = plan;
  const coordinates = list(plan.coordinates, 3, 6);
  if (!Number.isSafeInteger(threshold) || threshold < 2 || threshold >= coordinates.length) refuse();
  const domains = new Set();
  const placement = [];
  for (const coordinate of coordinates) {
    members(coordinate, ['primary', 'backups']);
    const media = new Set(), copies = [];
    for (const copy of [coordinate.primary, ...list(coordinate.backups, 1, 4)]) {
      members(copy, ['medium', 'site', 'administrator', 'additionalDomains']);
      const labels = [copy.medium, copy.site, copy.administrator, ...list(copy.additionalDomains, 0, 8)];
      if (labels.some((id) => typeof id !== 'string' || !domainId.test(id)) || media.has(copy.medium)) refuse();
      media.add(copy.medium);
      for (const id of labels) domains.add(id);
      copies.push(new Set(labels));
    }
    placement.push(copies);
  }
  for (const domain of domains) {
    const exposed = placement.filter((copies) => copies.some((ids) => ids.has(domain))).length;
    const surviving = placement.filter((copies) => copies.some((ids) => !ids.has(domain))).length;
    if (exposed >= threshold || surviving < threshold) refuse();
  }
  return Object.freeze({ capsules: coordinates.length, threshold, recoveryCount: threshold });
}
