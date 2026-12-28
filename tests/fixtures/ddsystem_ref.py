"""Reference DDP LZSS compressor (Cosetto/DDSystem ddp.py, verbatim)."""
import struct
def ddp_uncompress(compr: bytes, uncomprlen: int) -> bytearray:
    uncompr = bytearray(uncomprlen)
    curbyte = 0
    act_uncomprlen = 0
    compr_len = len(compr)

    while act_uncomprlen < uncomprlen and curbyte < compr_len:
        flag = compr[curbyte]
        curbyte += 1
        offset = 0

        if flag < 0x1D:
            copy_len = flag + 1
        elif flag == 0x1D:
            copy_len = compr[curbyte] + 0x1E
            curbyte += 1
        elif flag == 0x1E:
            copy_len = (compr[curbyte] << 8 | compr[curbyte + 1]) + 0x11E
            curbyte += 2
        elif flag == 0x1F:
            copy_len = (compr[curbyte] << 24 | compr[curbyte + 1] << 16 | 
                        compr[curbyte + 2] << 8 | compr[curbyte + 3])
            curbyte += 4
        else:
            if flag < 0x80:
                if (flag & 0x60) == 0x20:
                    copy_len = flag & 3
                    offset = (flag >> 2) & 7
                elif (flag & 0x60) == 0x40:
                    copy_len = (flag & 0x1F) + 4
                    offset = compr[curbyte]
                    curbyte += 1
                else:
                    offset = ((flag & 0x1F) << 8) | compr[curbyte]
                    curbyte += 1
                    flag = compr[curbyte]
                    curbyte += 1
                    if flag == 0xFE:
                        copy_len = (compr[curbyte] << 8 | compr[curbyte + 1]) + 0x102
                        curbyte += 2
                    elif flag == 0xFF:
                        copy_len = (compr[curbyte] << 24 | compr[curbyte + 1] << 16 | 
                                    compr[curbyte + 2] << 8 | compr[curbyte + 3])
                        curbyte += 4
                    else:
                        copy_len = flag + 4
            else:
                copy_len = (flag >> 5) & 3
                offset = ((flag & 0x1F) << 8) | compr[curbyte]
                curbyte += 1

            offset += 1
            copy_len += 3

        if offset > 0:
            for _ in range(copy_len):
                if act_uncomprlen < uncomprlen:
                    uncompr[act_uncomprlen] = uncompr[act_uncomprlen - offset]
                    act_uncomprlen += 1
        else:
            for _ in range(copy_len):
                if act_uncomprlen < uncomprlen and curbyte < compr_len:
                    uncompr[act_uncomprlen] = compr[curbyte]
                    act_uncomprlen += 1
                    curbyte += 1

    return uncompr

def ddp_compress(data: bytearray) -> bytearray:
    data = bytes(data)
    data_len = len(data)
    out = bytearray()
    pos = 0
    literals = bytearray()
    prefix_map = {}
    
    def flush_literals():
        nonlocal literals, out
        if not literals:
            return
        
        L = len(literals)
        if L <= 29:
            out.append(L - 1)
        elif L <= 285:
            out.append(0x1D)
            out.append(L - 30)
        elif L <= 65821:
            out.append(0x1E)
            out.extend(struct.pack('>H', L - 286)) 
        else:
            out.append(0x1F)
            out.extend(struct.pack('>I', L))       
        
        out.extend(literals)
        literals.clear()

    while pos < data_len:
        best_len = 0
        best_dist = 0
        
        if pos + 3 <= data_len:
            seq3 = data[pos:pos+3]
            candidates = prefix_map.get(seq3)
            
            if candidates:
                limit = max(-1, len(candidates) - 64)
                for i in range(len(candidates) - 1, limit, -1):
                    c_pos = candidates[i]
                    dist = pos - c_pos
                    
                    if dist > 8192:
                        break
                        
                    m_len = 3
                    while pos + m_len < data_len and data[c_pos + m_len] == data[pos + m_len]:
                        m_len += 1
                        
                    if m_len > best_len:
                        best_len = m_len
                        best_dist = dist
                        if best_len >= 255: 
                            break
                            
        if best_len >= 3:
            flush_literals()
            L = best_len
            O = best_dist
            
            if 3 <= L <= 6 and 1 <= O <= 8:
                out.append(0x20 | ((O - 1) << 2) | (L - 3))
            elif 3 <= L <= 6 and 1 <= O <= 8192:
                out.append(0x80 | ((L - 3) << 5) | ((O - 1) >> 8))
                out.append((O - 1) & 0xFF)
            elif 7 <= L <= 38 and 1 <= O <= 256:
                out.append(0x40 | (L - 7))
                out.append(O - 1)
            else:
                out.append(0x60 | ((O - 1) >> 8))
                out.append((O - 1) & 0xFF)
                
                L2 = L - 7
                if L2 <= 253:
                    out.append(L2)
                elif L - 0x105 <= 0xFFFF:
                    out.append(0xFE)
                    out.extend(struct.pack('>H', L - 0x105))
                else:
                    out.append(0xFF)
                    out.extend(struct.pack('>I', L - 3))
            
            for i in range(pos, pos + best_len):
                if i + 3 <= data_len:
                    s3 = data[i:i+3]
                    if s3 in prefix_map:
                        prefix_map[s3].append(i)
                        if len(prefix_map[s3]) > 128:
                            prefix_map[s3] = prefix_map[s3][-64:]
                    else:
                        prefix_map[s3] = [i]
            pos += best_len
        else:
            literals.append(data[pos])
            if pos + 3 <= data_len:
                seq3 = data[pos:pos+3]
                if seq3 in prefix_map:
                    prefix_map[seq3].append(pos)
                    if len(prefix_map[seq3]) > 128:
                        prefix_map[seq3] = prefix_map[seq3][-64:]
                else:
                    prefix_map[seq3] = [pos]
            pos += 1
            
    flush_literals()
    return out

