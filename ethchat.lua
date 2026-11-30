local p = Proto("ethchat", "EthChat Layer 2 Chat Protocol")

local types = { [1] = "HELLO", [2] = "MSG", [3] = "ACK", [4] = "BYE" }

local f_version  = ProtoField.uint8("ethchat.version", "Version", base.DEC)
local f_type     = ProtoField.uint8("ethchat.type", "Type", base.DEC, types)
local f_seq      = ProtoField.uint16("ethchat.seq", "Sequence", base.DEC)
local f_name_len = ProtoField.uint8("ethchat.name_len", "Name Length", base.DEC)
local f_name     = ProtoField.string("ethchat.name", "Nickname")
local f_msg_len  = ProtoField.uint16("ethchat.msg_len", "Message Length", base.DEC)
local f_msg      = ProtoField.string("ethchat.msg", "Message")

p.fields = { f_version, f_type, f_seq, f_name_len, f_name, f_msg_len, f_msg }

function p.dissector(buf, pinfo, tree)
    if buf:len() < 5 then return 0 end
    pinfo.cols.protocol = "ETHCHAT"

    local t = tree:add(p, buf(), "EthChat")
    t:add(f_version, buf(0, 1))
    t:add(f_type, buf(1, 1))
    t:add(f_seq, buf(2, 2))
    local name_len = buf(4, 1):uint()
    t:add(f_name_len, buf(4, 1))

    local pos = 5
    local name = ""
    if name_len > 0 then
        name = buf(pos, name_len):string()
        t:add(f_name, buf(pos, name_len))
    end
    pos = pos + name_len

    local msg = ""
    if buf:len() >= pos + 2 then
        local msg_len = buf(pos, 2):uint()
        t:add(f_msg_len, buf(pos, 2))
        pos = pos + 2
        if msg_len > 0 then
            msg = buf(pos, msg_len):string()
            t:add(f_msg, buf(pos, msg_len))
        end
    end

    local kind = types[buf(1, 1):uint()] or "?"
    local info = kind .. " seq=" .. buf(2, 2):uint() .. " from " .. name
    if kind == "MSG" then info = info .. ": " .. msg end
    pinfo.cols.info = info
    return buf:len()
end

DissectorTable.get("ethertype"):add(0x88B5, p)
