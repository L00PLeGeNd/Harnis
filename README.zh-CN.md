# Harnis

[![L00PLeGeNd/Harnis MCP server](https://glama.ai/mcp/servers/L00PLeGeNd/Harnis/badges/score.svg)](https://glama.ai/mcp/servers/L00PLeGeNd/Harnis)

本仓库是 [Witnis](https://github.com/L00PLeGeNd/Witnis)（搜索 **witnis-dev**）附带的 **stdio 安全带**，不是独立产品品牌。

## 怎么装（跟 Witnis 一起）

```bash
uvx witnis loop-init
# 或
pip install witnis
uvx witnis loop-init
```

会写出 MCP 包装配置 + 策略。Cursor / Claude 里只看到一个名叫 `witnis` 的服务器；Harnis 挡在 stdio 上，在 `tools/call` 进 Witnis 之前按策略裁决。

```json
{
  "mcpServers": {
    "witnis": {
      "command": "npx",
      "args": [
        "-y", "harnis", "mcp", "--preset", "coding-agent", "--",
        "uvx", "witnis", "mcp"
      ]
    }
  }
}
```

## 它不是什么

- **不是** OS 沙箱。没经过 `harnis mcp` 的流量不在范围内。
- **不要**当成第二个要推的品牌；文档与星标请去 Witnis。

Gitee 镜像：https://gitee.com/loopisme/harnis  
威胁模型：[THREAT_MODEL.md](THREAT_MODEL.md) · [English](README.md)
