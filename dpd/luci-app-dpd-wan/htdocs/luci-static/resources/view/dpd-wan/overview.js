'use strict';
'require view';
'require uci';
'require fs';
'require ui';
'require rpc';

/* One page, one Apply: pick existing netifd WAN interfaces, choose balance or
 * failover, done.  The backend (/usr/libexec/dpd-wan) owns the routing tables,
 * fw4 zone and dpd_kmod wan_ifname2 reconciliation. */

var callIfaces = rpc.declare({
	object: 'network.interface',
	method: 'dump',
	expect: { interface: [] }
});

var callApply = rpc.declare({
	object: 'uci',
	method: 'apply',
	params: [ 'timeout', 'rollback' ]
});

function readStatus() {
	return fs.read('/var/run/dpd-wan/status').then(function(t) {
		return t.trim().split('\n').filter(function(l) { return l.length; });
	}).catch(function() { return []; });
}

return view.extend({
	load: function() {
		return Promise.all([
			uci.load('dpd_wan'),
			/* rpc.declare({expect:{interface:[]}}) resolves to the array itself */
			callIfaces().catch(function() { return []; }),
			readStatus()
		]);
	},

	render: function(data) {
		var ifaces = (data[1] || []).filter(function(i) {
			return i.interface !== 'lan' && i.interface !== 'loopback';
		});
		var status = data[2];
		var self = this;

		var enabled = uci.get('dpd_wan', 'global', 'enabled') === '1';
		var mode = uci.get('dpd_wan', 'global', 'mode') || 'balance';
		var target = uci.get('dpd_wan', 'global', 'health_target') || '223.5.5.5';
		var interval = uci.get('dpd_wan', 'global', 'health_interval') || '5';
		var sections = uci.sections('dpd_wan', 'uplink');

		function ifaceOptions(sel) {
			return [ E('option', { value: '' }, '—') ].concat(ifaces.map(function(i) {
				return E('option', { value: i.interface, selected: i.interface === sel ? 'selected' : null },
					i.interface + (i.up ? ' (up)' : ' (down)'));
			}));
		}

		function row(ifn, weight, priority) {
			return E('tr', { 'data-row': '1' }, [
				E('td', {}, [ E('select', { 'data-ifn': '1', 'class': 'cbi-input-select' },
					ifaceOptions(ifn)) ]),
				E('td', {}, [ E('input', { 'data-weight': '1', type: 'text', value: weight || '1',
					'class': 'cbi-input-text', style: 'width:4em' }) ]),
				E('td', {}, [ E('input', { 'data-priority': '1', type: 'text', value: priority || '1',
					'class': 'cbi-input-text', style: 'width:4em' }) ]),
				E('td', {}, [ E('button', { 'class': 'cbi-button cbi-button-remove',
					click: function(ev) {
						ev.target.closest('tr').remove();
					} }, '删除') ])
			]);
		}

		var rows = sections.length ? sections.map(function(s) {
			return row(s.interface, s.weight, s.priority);
		}) : [
			row('wan', 1, 1),
			row('wan2', 1, 2)
		];

		var statusTable = status.length ? E('table', { 'class': 'table' }, [
			E('tr', {}, [ E('th', {}, '接口'), E('th', {}, '设备'), E('th', {}, '网关'),
				E('th', {}, '权重'), E('th', {}, '优先级'), E('th', {}, '状态') ])
		].concat(status.filter(function(l) { return !l.startsWith('mode='); }).map(function(l) {
			var f = l.split(' ');
			return E('tr', {}, [
				E('td', {}, f[0]), E('td', {}, f[1]), E('td', {}, f[2]),
				E('td', {}, f[3]), E('td', {}, f[4]),
				E('td', { style: f[5] === 'up' ? 'color:#2e7d32' : 'color:#c62828' },
					f[5] === 'up' ? '在线' : '离线')
			]);
		}))) : E('p', { 'class': 'cbi-value-description' }, '尚未应用或后端未运行。');

		function apply() {
			var list = [];
			document.querySelectorAll('tr[data-row]').forEach(function(tr) {
				var ifn = tr.querySelector('[data-ifn]').value;
				if (!ifn) return;
				list.push({
					ifn: ifn,
					weight: tr.querySelector('[data-weight]').value || '1',
					priority: tr.querySelector('[data-priority]').value || '1'
				});
			});

			uci.set('dpd_wan', 'global', 'enabled',
				document.querySelector('[data-enabled]').checked ? '1' : '0');
			uci.set('dpd_wan', 'global', 'mode',
				document.querySelector('[data-mode]').value);
			uci.set('dpd_wan', 'global', 'health_target',
				document.querySelector('[data-target]').value);
			uci.set('dpd_wan', 'global', 'health_interval',
				document.querySelector('[data-interval]').value);

			uci.sections('dpd_wan', 'uplink').forEach(function(s) {
				uci.remove('dpd_wan', s['.name']);
			});
			list.forEach(function(u) {
				var id = uci.add('dpd_wan', 'uplink');
				uci.set('dpd_wan', id, 'interface', u.ifn);
				uci.set('dpd_wan', id, 'weight', u.weight);
				uci.set('dpd_wan', id, 'priority', u.priority);
			});

			uci.save();
			return callApply(10000, false)
				/* synchronous apply so the reloaded page shows real state,
				 * then restart so the health daemon runs the new config */
				.then(function() { return fs.exec('/usr/libexec/dpd-wan', [ 'apply' ]); })
				.then(function() { return fs.exec('/etc/init.d/dpd-wan', [ 'restart' ]); })
				.then(function() { return new Promise(function(r) { setTimeout(r, 1500); }); })
				.then(function() {
					ui.addNotification(null, E('p', {}, '多 WAN 已应用。'), 'info');
					location.reload();
				})
				.catch(function(e) {
					ui.addNotification(null, E('p', {}, '应用失败：' + e), 'error');
				});
		}

		return E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, '多 WAN（负载 / 切换）'),
			E('div', { 'class': 'cbi-map-descr' },
				'选择已有的 WAN 接口。负载均衡按流分发，故障切换按优先级选主。'),
			E('div', { 'class': 'cbi-section' }, [
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, '启用'),
					E('div', { 'class': 'cbi-value-field' },
						E('input', { 'data-enabled': '1', type: 'checkbox',
							checked: enabled ? 'checked' : null }))
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, '模式'),
					E('div', { 'class': 'cbi-value-field' },
						E('select', { 'data-mode': '1', 'class': 'cbi-input-select' }, [
							E('option', { value: 'balance', selected: mode === 'balance' ? 'selected' : null }, '负载均衡'),
							E('option', { value: 'failover', selected: mode === 'failover' ? 'selected' : null }, '故障切换')
						]))
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, '健康检查目标'),
					E('div', { 'class': 'cbi-value-field' },
						E('input', { 'data-target': '1', type: 'text', value: target,
							'class': 'cbi-input-text' }))
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, '检查间隔（秒）'),
					E('div', { 'class': 'cbi-value-field' },
						E('input', { 'data-interval': '1', type: 'text', value: interval,
							'class': 'cbi-input-text' }))
				])
			]),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, 'WAN 接口'),
				E('table', { 'class': 'table' }, [
					E('tr', {}, [ E('th', {}, '接口'), E('th', {}, '权重'), E('th', {}, '优先级'), E('th', {}, '') ])
				].concat(rows)),
				E('button', { 'class': 'cbi-button cbi-button-add',
					click: function() {
						document.querySelector('table.table').appendChild(row('', 1, 1));
					} }, '添加 WAN'),
				E('p', { 'class': 'cbi-value-description' },
					'权重 1-8（负载均衡）；优先级 1 为主、数字越大越靠后（故障切换）。DPD 目前支持两个 WAN 设备。')
			]),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, '状态'),
				statusTable
			]),
			E('div', { 'class': 'cbi-page-actions' }, [
				E('button', { 'class': 'cbi-button cbi-button-apply', click: apply }, '应用')
			])
		]);
	}
});
