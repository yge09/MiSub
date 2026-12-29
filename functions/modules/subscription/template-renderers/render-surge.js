import { urlsToClashProxies } from '../../../utils/url-to-clash.js';
import {
    clashProxyToSurgeResult,
    sanitizeSurgeNodeName,
} from '../builtin-surge-generator.js';
import { getUniqueName } from '../name-utils.js';
import { normalizeUnifiedTemplateModel } from '../template-model.js';
import { pinRemoteRuleUrl } from '../builtin-rules-provider.js';

function escapeRegExp(str) {
    return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function buildProxyGroupLine(group) {
    const rawType = String(group.type || 'select').toLowerCase();
    let type = ['url-test', 'fallback', 'load-balance'].includes(rawType) ? rawType : 'select';
    const rawMembers = Array.isArray(group.members) ? group.members.filter(Boolean) : [];

    let memberList = rawMembers;
    if (['url-test', 'fallback', 'load-balance'].includes(type)) {
        const nonBuiltinMembers = rawMembers.filter(
            (member) =>
                !['DIRECT', 'REJECT', 'REJECT-DROP', 'PASS'].includes(
                    String(member).toUpperCase()
                )
        );
        if (nonBuiltinMembers.length > 0) {
            memberList = nonBuiltinMembers;
        } else {
            // Surge 的测速/负载均衡组不允许为空或仅含 REJECT/DIRECT，降级为 select 避免整份配置解析失败
            type = 'select';
            memberList = rawMembers.length > 0 ? rawMembers : ['DIRECT'];
        }
    } else if (memberList.length === 0) {
        memberList = ['DIRECT'];
    }

    const members = memberList.join(', ');
    // ACL4SSR regex filters are expanded to concrete group.members before rendering.
    // Surge policy-path accepts an external file/URL, not a node-name regex.
    const filter =
        Array.isArray(group.filters) && group.filters.length > 0 ? group.filters.join('|') : '';
    const tolerance = group.options?.tolerance;
    if (type === 'url-test') {
        const base = `${group.name} = url-test, ${members}, url=${group.options?.url || 'http://www.gstatic.com/generate_204'}, interval=${group.options?.interval || 300}`;
        return tolerance ? `${base}, tolerance=${tolerance}` : base;
    }
    if (type === 'fallback') {
        const base = `${group.name} = fallback, ${members}, url=${group.options?.url || 'http://www.gstatic.com/generate_204'}, interval=${group.options?.interval || 300}`;
        return tolerance ? `${base}, tolerance=${tolerance}` : base;
    }
    if (type === 'load-balance') {
        return filter
            ? `${group.name} = load-balance, ${members}, url=${group.options?.url || 'http://www.gstatic.com/generate_204'}, interval=${group.options?.interval || 300}`
            : `${group.name} = load-balance, ${members}`;
    }
    return `${group.name} = select, ${members}`;
}

function buildRuleLine(rule, { isChinaClient = false } = {}) {
    const type = String(rule.type || '').toUpperCase();
    if (!type) return null;
    if (type === 'RULE-SET')
        return `RULE-SET,${pinRemoteRuleUrl(rule.value, { isChinaClient })},${rule.policy}`;
    if (type === 'MATCH' || type === 'FINAL') return `FINAL,${rule.policy}`;
    if (type === 'GEOIP') return `GEOIP,${rule.value || 'CN'},${rule.policy}`;
    return `${type},${rule.value},${rule.policy}`;
}

export function renderSurgeFromTemplateModel(model, options = {}) {
    const normalizedModel = normalizeUnifiedTemplateModel(model);
    const nodeList = typeof options.nodeList === 'string' ? options.nodeList : '';
    const proxyUrls = nodeList
        .split('\n')
        .map((line) => line.trim())
        .filter((line) => line && !line.startsWith('#'));
    const rawProxies =
        Array.isArray(normalizedModel.proxies) && normalizedModel.proxies.length > 0
            ? normalizedModel.proxies
            : urlsToClashProxies(proxyUrls, options);

    const usedNames = new Map();
    const proxyLines = [];
    const wireguardSections = [];

    for (const rawProxy of rawProxies) {
        if (!rawProxy) continue;
        const baseName = sanitizeSurgeNodeName(rawProxy.name);
        const uniqueName = getUniqueName(baseName, usedNames);
        const proxy = uniqueName === rawProxy.name ? rawProxy : { ...rawProxy, name: uniqueName };
        const result = clashProxyToSurgeResult(proxy);
        if (!result) continue;

        let { proxyLine, wireguardSection } = result;
        if (uniqueName !== baseName) {
            proxyLine = proxyLine.replace(`${baseName} = `, `${uniqueName} = `);
            if (wireguardSection) {
                wireguardSection = wireguardSection.replace(
                    new RegExp(
                        `WG_${escapeRegExp(baseName.replace(/[^a-zA-Z0-9_\u4e00-\u9fa5]/g, '_'))}`,
                        'g'
                    ),
                    `WG_${uniqueName.replace(/[^a-zA-Z0-9_\u4e00-\u9fa5]/g, '_')}`
                );
            }
        }
        proxyLines.push(proxyLine);
        if (wireguardSection) {
            wireguardSections.push(wireguardSection);
        }
    }

    const wireguardBlock = wireguardSections.join('\n\n');
    const groupLines = normalizedModel.groups
        .filter((group) => Array.isArray(group.members) && group.members.length > 0)
        .map(buildProxyGroupLine)
        .filter(Boolean);

    const rawRuleLines = normalizedModel.rules
        .map((rule) => buildRuleLine(rule, { isChinaClient: options.isChinaClient }))
        .filter(Boolean);
    const nonFinalRules = rawRuleLines.filter((line) => !/^FINAL,/i.test(line));
    const finalRules = rawRuleLines.filter((line) => /^FINAL,/i.test(line));
    // Surge 要求 FINAL 必须是 [Rule] 的最后一条且只能有一条
    const ruleLines =
        finalRules.length > 0
            ? [...nonFinalRules, finalRules[0]]
            : groupLines.length > 0
              ? [...nonFinalRules, 'FINAL,DIRECT']
              : nonFinalRules;

    const managedConfigUrl =
        options.managedConfigUrl || normalizedModel.settings?.managedConfigUrl || '';
    const interval = options.interval || normalizedModel.settings?.interval || 86400;
    const managedHeader = managedConfigUrl
        ? [`#!MANAGED-CONFIG ${managedConfigUrl} interval=${interval} strict=false`, '']
        : [];

    return [
        ...managedHeader,
        '[General]',
        'dns-server = 223.5.5.5, 119.29.29.29',
        'encrypted-dns-server = h3://223.6.6.6/dns-query',
        'skip-proxy = 127.0.0.1, 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, 100.64.0.0/10, localhost, *.local, elpass.app, e.crashlytics.com, captive.apple.com, ::ffff:0:0:0:0/1, ::ffff:128:0:0:0/1, fe80::/10, fc00::/7, ::1/128',
        'tun-excluded-routes = 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, 100.64.0.0/10',
        'udp-policy-not-supported-behaviour = REJECT',
        'ipv6 = true',
        'ipv6-vif = auto',
        'internet-test-url = http://www.apple.com/library/test/success.html',
        'proxy-test-url = http://www.gstatic.com/generate_204',
        'test-timeout = 5',
        '',
        '[Proxy]',
        'DIRECT = direct',
        ...proxyLines,
        '',
        ...(wireguardBlock ? [wireguardBlock, ''] : []),
        '[Proxy Group]',
        ...groupLines,
        '',
        '[Rule]',
        ...ruleLines,
        '',
    ].join('\n');
}
