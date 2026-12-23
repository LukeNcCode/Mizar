import { defineConfig } from 'vitepress'

export default defineConfig({
  base: '/Mizar/',
  cleanUrls: true,
  lastUpdated: true,
  appearance: true,

  head: [
    ['link', { rel: 'icon', href: '/Mizar/favicon.ico' }],
    ['link', { rel: 'icon', type: 'image/png', href: '/Mizar/logo.png' }],
    [
      'script',
      {},
      "if (!localStorage.getItem('vitepress-theme-appearance')) { localStorage.setItem('vitepress-theme-appearance', 'light'); document.documentElement.classList.remove('dark'); }"
    ]
  ],

  themeConfig: {
    logo: '/logo.png',
    socialLinks: [
      { icon: 'github', link: 'https://github.com/LukeNcCode/Mizar' }
    ],
    search: {
      provider: 'local',
      options: {
        locales: {
          root: {
            translations: {
              button: {
                buttonText: '搜索文档',
                buttonAriaLabel: '搜索文档'
              },
              modal: {
                noResultsText: '没有找到相关内容',
                resetButtonTitle: '清除查询条件',
                footer: {
                  selectText: '选择',
                  navigateText: '切换',
                  closeText: '关闭'
                }
              }
            }
          }
        }
      }
    }
  },

  locales: {
    root: {
      label: '简体中文',
      lang: 'zh-CN',
      title: 'Mizar 文档',
      description: 'Mizar 压缩包工具使用手册与命令行参考',
      themeConfig: {
        nav: [
          { text: '使用指南', link: '/guide/getting-started', activeMatch: '/guide/' },
          { text: '命令行参考', link: '/reference/cli', activeMatch: '/reference/' },
          { text: '下载发布版', link: 'https://github.com/LukeNcCode/Mizar/releases' }
        ],
        sidebar: [
          {
            text: '使用指南',
            items: [
              { text: '文档概览', link: '/' },
              { text: '快速上手', link: '/guide/getting-started' },
              { text: '远程压缩包与鉴权', link: '/guide/remote' },
              { text: '搜索、挂载与分卷', link: '/guide/search-and-mount' },
              { text: '加密与安全防护', link: '/guide/security' },
              { text: 'AI 与 Agent 集成 (MCP)', link: '/guide/ai-and-mcp' }
            ]
          },
          {
            text: '参考',
            items: [
              { text: '命令行工具 (CLI)', link: '/reference/cli' }
            ]
          }
        ],
        outline: {
          label: '本页目录',
          level: [2, 3]
        },
        docFooter: {
          prev: '上一页',
          next: '下一页'
        },
        lastUpdated: {
          text: '最后更新于'
        },
        returnToTopLabel: '回到顶部',
        sidebarMenuLabel: '目录',
        darkModeSwitchLabel: '外观',
        lightModeSwitchTitle: '切换到浅色模式',
        darkModeSwitchTitle: '切换到深色模式',
        editLink: {
          pattern: 'https://github.com/LukeNcCode/Mizar/edit/main/docs/:path',
          text: '在 GitHub 上编辑此页'
        }
      }
    },

    en: {
      label: 'English',
      lang: 'en-US',
      title: 'Mizar Docs',
      description: 'User manual and CLI reference for Mizar archive manager',
      themeConfig: {
        nav: [
          { text: 'Guide', link: '/en/guide/getting-started', activeMatch: '/en/guide/' },
          { text: 'CLI Reference', link: '/en/reference/cli', activeMatch: '/en/reference/' },
          { text: 'Releases', link: 'https://github.com/LukeNcCode/Mizar/releases' }
        ],
        sidebar: [
          {
            text: 'Guide',
            items: [
              { text: 'Overview', link: '/en/' },
              { text: 'Getting Started', link: '/en/guide/getting-started' },
              { text: 'Remote Archives & Auth', link: '/en/guide/remote' },
              { text: 'Search, Mount & Volumes', link: '/en/guide/search-and-mount' },
              { text: 'Encryption & Security', link: '/en/guide/security' },
              { text: 'AI & Agent Integration (MCP)', link: '/en/guide/ai-and-mcp' }
            ]
          },
          {
            text: 'Reference',
            items: [
              { text: 'CLI Reference', link: '/en/reference/cli' }
            ]
          }
        ],
        outline: {
          label: 'On this page',
          level: [2, 3]
        },
        editLink: {
          pattern: 'https://github.com/LukeNcCode/Mizar/edit/main/docs/:path',
          text: 'Edit this page on GitHub'
        }
      }
    }
  }
})
