-- Source-checkout example. For a tool install use `rex-hardware rex-config`.
local project = os.getenv('HOME') .. '/rex-hardware'
dofile(project .. '/lua/rex-hardware.lua').setup {
  local_cli = project .. '/.venv/bin/rex-hardware',
  remote_cli = '/home/YOUR_LINUX_USER/.local/bin/rex-hardware',
}
