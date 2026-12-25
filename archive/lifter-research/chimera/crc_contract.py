"""Explicit reflected byte-stream CRC contracts and candidate step semantics.

No automatic loop matching or hardware availability claim. A hardware byte
step uses RAW state, without implicit seed initialization or final XOR.
"""
from dataclasses import dataclass
from functools import lru_cache

MASK32=(1<<32)-1
POLYNOMIALS={'ieee':0xEDB88320,'castagnoli':0x82F63B78}

class UnsupportedCRC(ValueError):pass

@dataclass(frozen=True,slots=True)
class CRCContract:
    algorithm:str
    reflected_polynomial:int
    seed:int=MASK32
    final_xor:int=MASK32
    width:int=32
    reflected:bool=True
    input_order:str='increasing-address'
    def __post_init__(self):
        if type(self.algorithm) is not str or self.algorithm not in POLYNOMIALS or type(self.reflected_polynomial) is not int or self.reflected_polynomial!=POLYNOMIALS[self.algorithm]:
            raise UnsupportedCRC('algorithm and reflected polynomial mismatch')
        if type(self.width) is not int or self.width!=32 or self.reflected is not True:
            raise UnsupportedCRC('only reflected CRC32 state is supported')
        if self.input_order!='increasing-address':
            raise UnsupportedCRC('only ordered single-byte stream is supported')
        if any(type(v) is not int or not 0<=v<=MASK32 for v in (self.seed,self.final_xor)):
            raise UnsupportedCRC('seed and final XOR must be uint32')

IEEE=CRCContract('ieee',POLYNOMIALS['ieee'])
CASTAGNOLI=CRCContract('castagnoli',POLYNOMIALS['castagnoli'])

def _check(contract,state,byte):
    if type(contract) is not CRCContract or type(state) is not int or not 0<=state<=MASK32 or type(byte) is not int or not 0<=byte<=255:
        raise UnsupportedCRC('byte-step contract requires raw uint32 state and uint8 byte')

def step_bitwise(contract,state,byte):
    """Independent direct reflected bit recurrence on raw state."""
    _check(contract,state,byte)
    acc=state^byte
    for _ in range(8):
        acc=(acc>>1)^(contract.reflected_polynomial if acc&1 else 0)
    return acc

@lru_cache(maxsize=2)
def byte_table(polynomial):
    """Construct 256 constants by linear combination of eight GF(2) bases."""
    if type(polynomial) is not int or polynomial not in POLYNOMIALS.values():
        raise UnsupportedCRC('unsupported reflected polynomial')
    basis=[]
    for k in range(8):
        v=1<<k
        for _ in range(8):v=(v>>1)^((-(v&1))&polynomial)
        basis.append(v)
    entries=[]
    for i in range(256):
        v=0
        for k in range(8):
            if i&(1<<k):v^=basis[k]
        entries.append(v)
    return tuple(entries)

def step_table(contract,state,byte):
    _check(contract,state,byte)
    return (state>>8)^byte_table(contract.reflected_polynomial)[(state^byte)&255]

def checksum(contract,data,*,table=False):
    """Apply explicit seed and final_xor; never implicit in raw byte step."""
    if type(contract) is not CRCContract or type(data) is not bytes or len(data)>16*1024*1024:
        raise UnsupportedCRC('expected CRC contract and bounded immutable byte stream')
    step=step_table if table else step_bitwise
    state=contract.seed
    for byte in data:state=step(contract,state,byte)
    return state^contract.final_xor

@dataclass(frozen=True,slots=True)
class HardwareByteCandidate:
    isa:str
    algorithm:str
    mnemonic:str
    required_feature:str
    operand_bits:int=8
    state_form:str='raw'

def select_hardware_byte(contract,isa,*,operand_bits=8,state_form='raw',input_order='increasing-address'):
    """Check semantic eligibility, not runtime hardware support.

    Only the byte step may match; seed and final XOR belong in caller.
    Multi-byte operands, reversed order, and already-finalized state are
    rejected rather than guessing byte layout or compensation.
    """
    if type(contract) is not CRCContract or type(operand_bits) is not int or operand_bits!=8 or state_form!='raw' or input_order!=contract.input_order:
        raise UnsupportedCRC('hardware candidate needs reflected raw byte-step with matching stream order')
    if isa=='x86_64':
        if contract.algorithm!='castagnoli':
            raise UnsupportedCRC('x86 SSE4.2 CRC32 computes Castagnoli CRC32C, not IEEE CRC32')
        return HardwareByteCandidate(isa,contract.algorithm,'crc32','sse4.2')
    if isa=='aarch64':
        mnemonic='crc32b' if contract.algorithm=='ieee' else 'crc32cb'
        return HardwareByteCandidate(isa,contract.algorithm,mnemonic,'crc32')
    raise UnsupportedCRC('unsupported hardware CRC ISA')
