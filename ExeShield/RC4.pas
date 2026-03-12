unit RC4;

interface

uses Windows;

procedure RC4Flush(); CDecl;
procedure RC4Init(pKey: Dword; dwKeyLen: Dword); CDecl;
procedure RC4C(pBlock: Dword; dwBlockLen: Dword); CDecl;
procedure RC4CryptBlock(Addr, Size, Key, KeyL : Dword);

var grc4_key : array [0..255] of byte;
    grc4_x : Dword;
    grc4_y : Dword;

implementation

procedure RC4Flush(); CDecl;
begin
ZeroMemory(@grc4_key, 256);
grc4_x := 0;
grc4_y := 0;
end;

procedure RC4Init(pKey: Dword; dwKeyLen: Dword); CDecl;
begin
Asm
  PUSH ESI
  PUSH EDI
  PUSH EBX
  XOR EAX,EAX
  MOV ECX,$0F0
  MOV grc4_x,EAX
  MOV grc4_y,EAX
  MOV ESI, offset grc4_key
  MOV EDX,$0FFFEFDFC
  MOV EAX,$0FBFAF9F8
  MOV EBX,$0F7F6F5F4
  MOV EDI,$0F3F2F1F0
@@L014:
  MOV DWORD PTR DS:[ECX+ESI+$0C],EDX
  MOV DWORD PTR DS:[ECX+ESI+$8],EAX
  MOV DWORD PTR DS:[ECX+ESI+$4],EBX
  MOV DWORD PTR DS:[ECX+ESI],EDI
  SUB EDX,$10101010
  SUB EAX,$10101010
  SUB EBX,$10101010
  SUB EDI,$10101010
  SUB ECX,$10
  JNS @@L014
  XOR EDX,EDX
  XOR ECX,ECX
  MOV ESI,pKey
  XOR EBX,EBX
  MOV EDI,dwKeyLen
@@L029:
  MOV AL,byte ptr grc4_key[ECX]
  //MOV AL,BYTE PTR DS:[ECX+@grc4_key]
  ADD DL,BYTE PTR DS:[EBX+ESI]
  ADD DL,AL
  MOV AH,byte ptr grc4_key[EDX]
  //MOV AH,BYTE PTR DS:[EDX+@grc4_key]
  INC EBX
  MOV byte ptr grc4_key[EDX],AL
  //MOV BYTE PTR DS:[EDX+@grc4_key],AL
  MOV byte ptr grc4_key[ECX],AH
  //MOV BYTE PTR DS:[ECX+@grc4_key],AH
  CMP EBX,EDI
  JNB @@L041
  INC CL
  JNZ @@L029
  JMP @@L044
@@L041:
  XOR EBX,EBX
  INC CL
  JNZ @@L029
@@L044:
  POP EBX
  POP EDI
  POP ESI
end;
end;

procedure RC4C(pBlock: Dword; dwBlockLen: Dword); CDecl;
begin
Asm
  PUSH ESI
  PUSH EDI
  PUSH EBX
  MOV EDI,pBlock
  MOV EDX,grc4_x
  MOV ECX,dwBlockLen
  MOV EBX,grc4_y
  DEC EDI
  XOR EAX,EAX
@@L011:
  ADD BL,BYTE PTR grc4_key[EDX + 1]
  MOV AL,BYTE PTR grc4_key[EDX + 1]
  MOV CH,BYTE PTR grc4_key[EBX]
  MOV BYTE PTR grc4_key[EBX],AL
  MOV BYTE PTR grc4_key[EDX+1],CH
  ADD AL,CH
  INC EDI
  MOV AL,BYTE PTR grc4_key[EAX]
  INC DL
  XOR BYTE PTR DS:[EDI],AL
  DEC CL
  JNZ @@L011
  MOV grc4_x,EDX
  MOV grc4_y,EBX
  POP EBX
  POP EDI
  POP ESI
end;
end;

procedure RC4CryptBlock(Addr, Size, Key, KeyL : Dword);
var i : Dword;
begin
     i := 0;
     RC4Flush();
     RC4Init(Key, KeyL);
     repeat
          if ((Size - i) >= $100) then
          begin
               RC4C(Addr + i, $100);
               i := i + $100;
          end
          else
          begin
               RC4C(Addr + i, (Size - i));
               i := i + (Size - i);
          end;
     until (i >= Size);
end;

end.
