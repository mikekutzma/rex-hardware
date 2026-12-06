local M = {}

function M.setup(options)
  local function local_command(argv, timeout)
    local res, err = rex.exec(argv, { timeout = timeout or 75 })
    if not res or not res.ok then error(err or res.stderr or 'hardware command failed') end
    return assert(rex.json.decode(res.stdout))
  end

  for _, def in ipairs({
    {'share', 'Share device…'}, {'monitor', 'Open serial monitor…'},
    {'status', 'Show device status…'}, {'reset', 'Pulse UART reset…'}, {'disconnect', 'Stop sharing device…'},
  }) do
    local op = def[1]
    rex.action {
      name = 'hardware_' .. op, title = 'Hardware: ' .. def[2],
      run = function(ctx)
        local host = assert(rex.call('server.status').host_id)
        local args = {options.local_cli, 'choices', host}
        if op ~= 'share' then table.insert(args, '--all') end
        local items = local_command(args)
        local pair_item = 'Pair a new USB device…'
        if op == 'share' then table.insert(items, pair_item) end
        if #items == 0 then error('No eligible hardware for this server; check USB identity and local allowlist') end
        local name = rex.ui.pick { title = 'Hardware: ' .. op, items = items }
        if not name then return end
        if op == 'share' then
          if name == pair_item then
            name = local_command({options.local_cli, 'pair', host}, 300).alias
            if not name then return end
          end
          return local_command({options.local_cli, 'start', name, ctx.session_id})
        end
        return rex.session.new_split {
          session_id = ctx.session_id, anchor_id = ctx.block_id, direction = 'vertical', side = 'after', focus = true,
          layout = rex.layout.block {
            flavor = 'com.superlogical.terminal.shell', label = 'Hardware: ' .. name,
            options = { command = {options.remote_cli or 'rex-hardware', op, name}, shell = 'none', exit = {on_completion = op == 'monitor'} },
          },
        }
      end,
    }
  end
end

return M
