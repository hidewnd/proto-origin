"""Official MCP SDK stdio host; token stays in inherited environment, never argv."""
import asyncio
import importlib.metadata
import json
import os
import sys
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


async def main():
    parameters = StdioServerParameters(
        command=os.environ['PROTOORIGIN_MCP_BIN'],
        env={key: os.environ[key] for key in ('PROTOORIGIN_HOME', 'PROTOORIGIN_MCP_TOKEN')},
    )
    async with stdio_client(parameters) as (read, write):
        async with ClientSession(read, write) as session:
            initialized = await session.initialize()
            tools = await session.list_tools()
            assert {tool.name for tool in tools.tools} == {
                'read_fields',
                'run_task',
                'list_authorized_items',
                'forward_ssh',
                'forward_http',
                'get_approval_status',
                'import_local_files',
                'save_category',
                'update_item_metadata',
            }
            print(json.dumps({'ready': True, 'sdk': importlib.metadata.version('mcp'),
                              'protocol': initialized.model_dump(by_alias=True)['protocolVersion'],
                              'host_pid': os.getpid()}), flush=True)
            while line := await asyncio.to_thread(sys.stdin.readline):
                command = json.loads(line)
                if command.get('stop'):
                    break
                result = await session.call_tool(command['tool'], command.get('args', {}))
                bodies = [json.loads(content.text) for content in result.content if content.type == 'text']
                print(json.dumps({'failed': result.model_dump(by_alias=True)['isError'], 'body': bodies[0]}), flush=True)


if __name__ == '__main__':
    asyncio.run(main())
