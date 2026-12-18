import { slug } from 'github-slugger'
import { defineConfig } from 'vitepress'

const repository = 'https://github.com/hajidishu/oxrift'
const installGuide = `${repository}/blob/main/README.md#linux-一键安装`
const protocols = [
  ['SOCKS5', 'socks5'],
  ['VLESS', 'vless'],
  ['VMess', 'vmess'],
  ['Trojan', 'trojan'],
  ['AnyTLS', 'anytls'],
  ['Mieru', 'mieru'],
  ['Shadowsocks', 'shadowsocks'],
  ['Hysteria2', 'hysteria2'],
  ['TUIC', 'tuic'],
  ['Snell', 'snell'],
  ['MASQUE', 'masque'],
  ['NaïveProxy', 'naive'],
] as const

export default defineConfig({
  lang: 'zh-CN',
  title: 'Oxrift',
  description: 'Oxrift 安装指南和配置参考',
  base: '/oxrift/',
  srcExclude: ['benchmarking.md'],
  markdown: {
    anchor: { slugify: slug },
  },
  themeConfig: {
    nav: [
      { text: '安装', link: installGuide },
      { text: '配置', link: '/configuration' },
      { text: '版本发布', link: `${repository}/releases` },
    ],
    sidebar: [
      {
        text: '开始使用',
        items: [
          { text: 'Linux 一键安装', link: installGuide },
          { text: '配置参考', link: '/configuration' },
          { text: '系统代理', link: '/system-proxy' },
          { text: '推荐配置示例', link: '/configuration-example' },
          { text: 'V2Node 面板接入', link: '/panels/v2node' },
          { text: 'Xboard 机器模式', link: '/panels/xbnode' },
          { text: 'PPanel 接入', link: '/panels/ppanel' },
        ],
      },
      {
        text: '路由与 DNS',
        items: [
          { text: '路由', link: '/routing' },
          { text: '流量嗅探', link: '/sniff' },
          { text: 'DNS', link: '/dns' },
          { text: 'GeoSite 和 GeoIP', link: '/geodata' },
        ],
      },
      {
        text: '入站',
        collapsed: true,
        items: [
          { text: '通用字段', link: '/inbounds/README' },
          { text: 'HTTP', link: '/inbounds/http' },
          { text: 'TUN', link: '/inbounds/tun' },
          { text: 'REDIRECT', link: '/inbounds/redirect' },
          { text: 'TPROXY', link: '/inbounds/tproxy' },
          ...protocols.map(([text, name]) => ({ text, link: `/inbounds/${name}` })),
        ],
      },
      {
        text: '出站',
        collapsed: true,
        items: [
          { text: '通用字段', link: '/outbounds/README' },
          { text: 'HTTP', link: '/outbounds/http' },
          { text: '直连', link: '/outbounds/direct' },
          { text: '拒绝', link: '/outbounds/reject' },
          ...protocols.map(([text, name]) => ({ text, link: `/outbounds/${name}` })),
        ],
      },
      {
        text: '传输',
        collapsed: true,
        items: [
          { text: '传输方式', link: '/transports/README' },
          { text: 'RAW (TCP)', link: '/transports/raw' },
          { text: 'WebSocket', link: '/transports/websocket' },
          { text: 'HTTPUpgrade', link: '/transports/httpupgrade' },
          { text: 'HTTP/2', link: '/transports/h2' },
          { text: 'gRPC', link: '/transports/grpc' },
          { text: 'QUIC', link: '/transports/quic' },
          { text: 'XHTTP', link: '/transports/xhttp' },
          { text: 'mKCP', link: '/transports/mkcp' },
        ],
      },
      {
        text: '安全',
        collapsed: true,
        items: [
          { text: '安全设置', link: '/security/README' },
          { text: 'TLS', link: '/security/tls' },
          { text: 'ACME 自动证书', link: '/security/acme' },
          { text: 'REALITY', link: '/security/reality' },
        ],
      },
      {
        text: '规划',
        collapsed: true,
        items: [
          { text: '规则提供者', link: '/rule-providers' },
          { text: '代理提供者', link: '/proxy-providers' },
          { text: '出站组', link: '/outbound-groups' },
          { text: '待办', link: '/TODO' },
        ],
      },
    ],
    search: {
      provider: 'local',
      options: {
        translations: {
          button: { buttonText: '搜索文档', buttonAriaLabel: '搜索文档' },
          modal: {
            displayDetails: '显示详细结果',
            resetButtonTitle: '清除搜索',
            backButtonTitle: '返回',
            noResultsText: '没有找到结果',
            footer: { selectText: '选择', navigateText: '切换', closeText: '关闭' },
          },
        },
      },
    },
    outline: { label: '本页目录', level: [2, 3] },
    docFooter: { prev: '上一篇', next: '下一篇' },
    sidebarMenuLabel: '文档导航',
    returnToTopLabel: '返回顶部',
    darkModeSwitchLabel: '外观',
    lightModeSwitchTitle: '切换到浅色模式',
    darkModeSwitchTitle: '切换到深色模式',
    editLink: { pattern: `${repository}/edit/main/docs/:path`, text: '在 GitHub 上编辑此页' },
    socialLinks: [{ icon: 'github', link: repository }],
  },
})
