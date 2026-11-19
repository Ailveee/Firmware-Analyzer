import asyncio, sys
from mcp import Client

async def main(url: str, tool: str, key: str, value: str) -> None:
    async with Client(url) as client:
        tools = await client.list_tools()
        print("tools:", [t.name for t in tools.tools])
        result = await client.call_tool(tool, {key: value})
        print(result.structured_content or result.content)

if __name__ == "__main__":
    # e.g. python smoke_test.py http://localhost:8002/mcp scan_filesystem root /firmware/_DVRF_v05.bin.extracted/squashfs-root
    asyncio.run(main(*sys.argv[1:5]))
