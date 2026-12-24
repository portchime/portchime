// Run the pinned rehearsal's actual event handlers with a clock and small DOM stand-ins.
const fs = require('node:fs')
const vm = require('node:vm')
const crypto = require('node:crypto')
const cases = require('./prompts.json')

function check(ok, name) {
  if (!ok) throw new Error('Prompt check failed at ' + name)
}

const html = fs.readFileSync(process.argv[2])
check(crypto.createHash('sha256').update(html).digest('hex') ===
  '2361cd1f99d3562fbce80c3ad4943ef7d48bdff2b4558d0a9214f798e8f4079a', 'digest')
const script = html.toString().split('<script>')[1].split('</script>')[0]
const nodes = new Map()
function node(id) {
  if (!nodes.has(id)) nodes.set(id, {
    id, value: '', textContent: '', contains: () => false, focus() {},
    setAttribute(key, value) { this[key] = value },
    addEventListener(key, fn) { this[key] = fn },
    querySelector() { return node('heading') }
  })
  return nodes.get(id)
}
const document = Object.assign(node('document'), {getElementById: node, querySelectorAll: () => []})
let ms = 1000
node('scenario').value = 'normal'
const context = vm.createContext({
  document, Date: {now: () => ms}, performance: {now: () => ms}, setInterval() {}
})
const run = code => vm.runInContext(code, context, {timeout: 1000})
run(script)
const click = (side, action) => {
  check(node(side).innerHTML.includes('data-action="' + action + '"'), action)
  node(side).click({detail: 1, target: {closest: () => ({dataset: {action}})}})
}
const enter = (target, repeat = false) => {
  document.keydown({key: 'Enter', target, repeat, preventDefault() {}})
}
function expect(name, side = 'studio') {
  const [state, text] = cases[name]
  const phase = run('stage')
  const actual = phase === 'compare' ? 'consumed' : phase === 'claim' ? 'available' : phase
  check(actual === state && (node(side).innerHTML || node(side).textContent).includes(text), name)
}
for (const joinFirst of [true, false]) {
  node('restart').onclick()
  expect('ready')
  if (joinFirst) click('travel', 'prepare')
  ms += 600000
  check(run('deadline === null'), 'setup')
  click('studio', 'issue')
  if (!joinFirst) click('travel', 'prepare')
  expect('prepare', 'travel')
  expect('issue')
  const sample = run('sample')
  check(sample.startsWith('0'), 'leading zero')
  const other = sample.startsWith('000') ? '001000000' : '000000000'
  for (const [name, value] of [
    ['incomplete', sample.slice(1)],
    ['checksum', sample.slice(0, 9) + (Number(sample[9]) + 1) % 10],
    ['tab', '\t' + sample],
    ['other', other + run('checkDigit("' + other + '")')]
  ]) {
    node('problem').textContent = ''
    node('entry').value = value
    enter(node('entry'))
    expect(name, 'problem')
    check(node('entry').value === value && run('stage === "claim"'), 'editable')
  }
  click('studio', 'cancel')
  expect('cancel')
  click('studio', 'issue')
  ms += 300000
  run('tick()')
  expect('expire')
  click('studio', 'issue')
  expect('reissue')
  check(sample !== run('sample'), 'fresh code')
  node('entry').value = run('sample').replace(/^(...)(...)/, '$1 $2 ')
  enter(node('entry'))
  enter(node('entry'), true)
  enter(node('heading'))
  for (const side of ['studio', 'travel']) expect('grouped', side)
  check(run('sample === "" && !votes.some(Boolean) && records.every(x => x === "absent")'),
    'no approval or record')
  click('travel', 'cancel')
}
console.log('P06B script simulation passed. Both setup orders, ' +
  Object.keys(cases).length + ' prompt cases, zero approvals.')
