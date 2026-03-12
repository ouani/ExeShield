unit Loader;

interface

uses Windows, SysUtils, PeLib, Classes, Dialogs, RC4;

type
    PTPackedSection = ^TPackedSection;
    TPackedSection = packed record
    VirtualAddress, Size, PackedSize : Dword;
end;

type
    PTInstructions = ^TInstructions;
    TInstructions = packed record
    Instruction : Byte;
    Address : Dword;
end;

type
    PTData = ^TData;
    TData = packed record
    hInst : Dword;
    WndName : array [0..18] of byte;
    hFont : Dword;
    hEdit : Dword;
    hBtn : Dword;
    btn_txt : array [0..8] of byte; //('C','o','n','t','i','n','u','e',0);
    cl_btn : array [0..6] of byte; //('B','U','T','T','O','N',0);
    cl_edit : array [0..4] of byte; //('E','D','I','T',0);
    Font : array [0..6] of byte;
    PassW : array [0..255] of byte;
    PassWLen : Dword;
    CyCookie : array [0..8] of byte;
    Cookie : array [0..8] of byte;
    rc4_key : array [0..255] of byte;
    rc4_x : Dword;
    rc4_y : Dword;

    Kernel32Name : array [0..12] of byte;
    Kernel32Handle : Dword;
    LoadLibraryAName : array [0..12] of byte;
    LoadLibraryAHandle : Dword;
    GetProcAddressName : array [0..14] of byte;
    GetProcAddressHandle : Dword;
    GlobalFreeName : array [0..10] of byte;
    GlobalFreeHandle : Dword;
    GlobalAllocName : array [0..11] of byte;
    GlobalAllocHandle : Dword;
    GetModuleHandleAName : array [0..16] of byte;
    GetModuleHandleAHandle : Dword;
    ExitProcessName : array [0..11] of byte;
    ExitProcessHandle : Dword;

    User32Name : array [0..10] of byte;
    User32Handle : Dword;
    MessageBoxAName : array [0..11] of byte;
    MessageBoxAHandle : Dword;
    SendMessageAName : array [0..12] of byte;
    SendMessageAHandle : Dword;
    DialogBoxIndirectParamAName : array [0..23] of byte;
    DialogBoxIndirectParamAHandle : Dword;
    CreateWindowExAName : array [0..15] of byte;
    CreateWindowExAHandle : Dword;
    EndDialogName : array [0..9] of byte;
    EndDialogHandle : Dword;
    GetWindowTextLengthAName : array [0..20] of byte;
    GetWindowTextLengthAHandle : Dword;

    Comctl32Name : array [0..12] of byte;
    Comctl32Handle : Dword;
    InitCommonControlsName : array [0..18] of byte;
    InitCommonControlsHandle : Dword;

    Gdi32Name : array [0..9] of byte;
    Gdi32Handle : Dword;
    CreateFontAName : array [0..11] of byte;
    CreateFontAHandle : Dword;

    DatasCryptKey : array [0..52] of byte;
    Oep : Dword;

    ShowWindowName : array [0..10] of byte;
    ShowWindowHandle : Dword;

    //LoadLibraryHash, GetProcAddressHash : Dword;
end;

type
    PTDataVA = ^TDataVA;
    TDataVA = packed record
    hInst, WndName, hFont, hEdit, hBtn, btn_txt, cl_btn, cl_edit, Font, PassW, PassWLen, CyCookie, Cookie, rc4_key, rc4_x, rc4_y : Dword;
    Kernel32Name, Kernel32Handle, LoadLibraryAName, LoadLibraryAHandle, GetProcAddressName : Dword;
    GetProcAddressHandle, GlobalFreeName, GlobalFreeHandle, GlobalAllocName, GlobalAllocHandle : Dword;
    GetModuleHandleAName, GetModuleHandleAHandle, ExitProcessName, ExitProcessHandle : Dword;
    User32Name, User32Handle, MessageBoxAName, MessageBoxAHandle, SendMessageAName, SendMessageAHandle : Dword;
    DialogBoxIndirectParamAName, DialogBoxIndirectParamAHandle, CreateWindowExAName, CreateWindowExAHandle : Dword;
    EndDialogName, EndDialogHandle, GetWindowTextLengthAName, GetWindowTextLengthAHandle : Dword;
    Comctl32Name, Comctl32Handle, InitCommonControlsName, InitCommonControlsHandle : Dword;
    Gdi32Name, Gdi32Handle, CreateFontAName, CreateFontAHandle : Dword;
    DatasCryptKey, Oep : Dword;
    ShowWindowName, ShowWindowHandle : Dword;
end;

procedure AsmUnCompressor(); CDecl;
procedure UnCompressorCaller(); CDecl;
procedure MainLoader(); CDecl;
//procedure Protect(); CDecl;
//procedure RC4Initialiser(); CDecl;
//procedure RC4Crypter(); CDecl;

procedure InitDatas(var Datas : PTData; Key: PChar; COep : Dword);

procedure SetMemo(MemoF : Pointer);
procedure ComputeDatasVA(DataPatternVA : Dword);

function InjectLoader(WMemFile: TMemoryStream; ImageBase, OEP, LoaderSection, LoaderSectionVA, BiggestRawSize: Dword; SectionsData: array of TPackedSection; Key: PChar): Dword;
function SizeOfCode(Func: Integer): Dword;

var UnCompressorSize, UnCompressorCallerSize, MainLoaderSize: Dword;
    DatasVA : TDataVA;
    FuncMemo : procedure(Line : String);

implementation

procedure AsmUnCompressor(); CDecl;
begin
Asm
        PUSH EBP
        PUSH EDI
        PUSH ESI
        PUSH EBX
        PUSH ECX
        PUSH EDX
        SUB ESP,$8
        MOV EBX,ESP
        CLD
        MOV ESI,DWORD PTR DS:[EBX+$24]
        MOV EDI,DWORD PTR DS:[EBX+$2C]
        MOV EAX,EDI
        MOV EDX,DWORD PTR DS:[EBX+$30]
        ADD EAX,DWORD PTR DS:[EDX]
        JB @@L1
        MOV DWORD PTR DS:[EBX],EAX
        MOV EAX,ESI
        ADD EAX,DWORD PTR DS:[EBX+$28]
        JB @@L1
        MOV DWORD PTR DS:[EBX+$4],EAX
        OR EBP,$FFFFFFFF
        XOR ECX,ECX
        JMP @@L2
        NOP
        NOP
        NOP
        NOP
        NOP
        NOP
        NOP
        NOP
        NOP
        NOP
@@L6:	CMP ESI,DWORD PTR SS:[ESP+$4]
        JNB @@L3
        CMP EDI,DWORD PTR SS:[ESP]
        JNB @@L4
        MOV AL,BYTE PTR DS:[ESI]
        INC ESI
        MOV BYTE PTR DS:[EDI],AL
        INC EDI
@@L26:	ADD BL,BL
        JNB @@L5
        JNZ @@L6
@@L2:	CMP ESI,DWORD PTR SS:[ESP+$4]
        JNB @@L3
        MOV BL,BYTE PTR DS:[ESI]
        INC ESI
        ADC BL,BL
        JB @@L6
@@L5:   MOV EAX,$1
@@L12:  ADD BL,BL
        JNZ @@L7
        CMP ESI,DWORD PTR SS:[ESP+4]
        JNB @@L3
        MOV BL,BYTE PTR DS:[ESI]
        INC ESI
        ADC BL,BL
@@L7:	ADC EAX,EAX
        JS @@L8
        ADD BL,BL
        JNB @@L9
        JNZ @@L10
        CMP ESI,DWORD PTR SS:[ESP+$4]
        JNB @@L3
        MOV BL,BYTE PTR DS:[ESI]
        INC ESI
        ADC BL,BL
        JB @@L10
@@L9:	DEC EAX
        ADD BL,BL
        JNZ @@L11
        CMP ESI,DWORD PTR SS:[ESP+$4]
        JNB @@L3
        MOV BL,BYTE PTR DS:[ESI]
        INC ESI
        ADC BL,BL
@@L11:	ADC EAX,EAX
        JS @@L8
        JMP @@L12
@@L10:	CMP EAX,$1000002
        JA @@L8
        SUB EAX,$3
        JB @@L13
        SHL EAX,$8
        CMP ESI,DWORD PTR SS:[ESP+$4]
        JNB @@L3
        MOV AL,BYTE PTR DS:[ESI]
        INC ESI
        XOR EAX,$FFFFFFFF
        JE @@L14
        JNS @@L8
        SAR EAX,$1
        MOV EBP,EAX
        JNB @@L15
@@L19:	ADD BL,BL
        JNZ @@L16
        CMP ESI,DWORD PTR SS:[ESP+$4]
        JNB @@L3
        MOV BL,BYTE PTR DS:[ESI]
        INC ESI
        ADC BL,BL
@@L16:	ADC ECX,ECX
        JMP @@L17
@@L13:	ADD BL,BL
        JNZ @@L18
        CMP ESI,DWORD PTR SS:[ESP+$4]
        JNB @@L3
        MOV BL,BYTE PTR DS:[ESI]
        INC ESI
        ADC BL,BL
@@L18:	JB @@L19
@@L15:	INC ECX
        ADD BL,BL
        JNZ @@L20
        CMP ESI,DWORD PTR SS:[ESP+$4]
        JNB @@L3
        MOV BL,BYTE PTR DS:[ESI]
        INC ESI
        ADC BL,BL
@@L20:	JB @@L19
@@L22:	ADD BL,BL
        JNZ @@L21
        CMP ESI,DWORD PTR SS:[ESP+$4]
        JNB @@L3
        MOV BL,BYTE PTR DS:[ESI]
        INC ESI
        ADC BL,BL
@@L21:	ADC ECX,ECX
        JS @@L4
        ADD BL,BL
        JNB @@L22
        JNZ @@L23
        CMP ESI,DWORD PTR SS:[ESP+$4]
        JNB @@L3
        MOV BL,BYTE PTR DS:[ESI]
        INC ESI
        ADC BL,BL
        JNB @@L22
@@L23:	ADD ECX,$2
@@L17:	CMP EBP,$FFFFFB00
        ADC ECX,$2
        MOV EDX,EDI
        ADD EDX,ECX
        JB @@L4
        CMP EDX,DWORD PTR SS:[ESP]
        JA @@L4
        MOV EDX,EDI
        ADD EDX,EBP
        JNB @@L8
        CMP EDX,DWORD PTR SS:[ESP+$2C]
        JB @@L8
        CMP EBP,$-4
        JBE @@L24
@@L25:	MOV AL,BYTE PTR DS:[EDX]
        INC EDX
        MOV BYTE PTR DS:[EDI],AL
        INC EDI
        DEC ECX
        JNZ @@L25
        JMP @@L26
@@L24:	MOV EAX,DWORD PTR DS:[EDX]
        ADD EDX,$4
        MOV DWORD PTR DS:[EDI],EAX
        ADD EDI,$4
        SUB ECX,$4
        JA @@L24
        ADD EDI,ECX
        XOR ECX,ECX
        JMP @@L26
@@L14:	CMP EDI,DWORD PTR SS:[ESP]
        JA @@L4
        CMP ESI,DWORD PTR SS:[ESP+$4]
        JBE @@L27
@@L3:	MOV EAX,$FFFFFF37
        JMP @@L28
@@L27:	JE @@L28
        DEC EAX
        MOV AL,$33
@@L28:	SUB EDI,DWORD PTR SS:[ESP+$2C]
        MOV EDX,DWORD PTR SS:[ESP+$30]
        MOV DWORD PTR DS:[EDX],EDI
        ADD ESP,$8
        POP EDX
        POP ECX
        POP EBX
        POP ESI
        POP EDI
        POP EBP
        RETN
@@L4:	MOV EAX,$FFFFFF36
        JMP @@L28
@@L8:	MOV EAX,$FFFFFF35
        JMP @@L28
@@L1:	OR EAX,$FFFFFFFF
        JMP @@L28
        MOV EAX,EAX

        INC EBP  //'E'
        POP EAX  //'X'
        INC EBP  //'E'
        PUSH EBX //'S'
        DEC EAX  //'H'
        DEC ECX  //'I'
        INC EBP  //'E'
        DEC ESP  //'L'
        INC ESP  //'D'
        INC EBP  //'E'
        DEC ESI  //'N'
        INC ESP  //'D'
end;
end;

procedure UnCompressorCaller(); Cdecl;
begin
Asm
        //MOV EDX, ADDR_UNCOMP_DATA
        //MOV EDI, ADDR_FUNC_UNCOMP
        //MOV ESI, ADDR_BUFF_TMP
        push ebp
        mov ebp, esp
@@L1:   CMP DWORD PTR DS:[EDX], 0
        JE @@L2
        PUSH $0
        LEA ECX, DWORD PTR DS:[EDX+4]
        PUSH ECX
        PUSH ESI
        PUSH DWORD PTR DS:[EDX+8]
        PUSH DWORD PTR DS:[EDX]
        CALL EDI
        MOV ECX, DWORD PTR DS:[ECX]
        PUSH EDI
        PUSH ESI
        MOV EDI, DWORD PTR DS:[EDX]
        REP MOVS BYTE PTR ES:[EDI],BYTE PTR DS:[ESI]
        POP ESI
        POP EDI
        ADD EDX, $0C
        JMP @@L1

@@L2:   MOV EBX, [EBP + $8]
        MOV ECX, [EBP + $0C]
        mov edx, ebx
        MOV EBX, [EBX + $3D8]
        XOR EBX, $00071189
        MOV DWORD PTR DS:[ESI], EBX
        mov esp, ebp
        pop ebp

        pushad
      	push 0
	push ECX
	call [edx + $0340] //EndDialog
        popad

        {pushad
        push 0
        push [edx]
        call [edx + $03E0] //ShowWindow
        popad}

        JMP DWORD PTR DS:[ESI]

        INC EBP  //'E'
        POP EAX  //'X'
        INC EBP  //'E'
        PUSH EBX //'S'
        DEC EAX  //'H'
        DEC ECX  //'I'
        INC EBP  //'E'
        DEC ESP  //'L'
        INC ESP  //'D'
        INC EBP  //'E'
        DEC ESI  //'N'
        INC ESP  //'D'
end;
end;

procedure MainLoader(); CDecl;
begin
Asm
        //mov edx, DATAS
        //mov ecx, SECDATAS
        //mov ebx, UnCompressorAddr
        db $0E8
        dd $0
        pop eax
        add eax, $15
        mov [eax], edx
        add eax, $10
        mov [eax], ecx
        add eax, $10
        mov [eax], ebx
        jmp @@end_rc4
@@store_datas_addr:
        nop
        nop
        nop
        nop
@@store_datas_addr_get:
        db $0E8
        dd $0
        pop edx
        sub edx, $09
        mov edx, [edx]
        ret
@@store_secdatas_addr:
        nop
        nop
        nop
        nop
@@store_secdatas_addr_get:
        db $0E8
        dd $0
        pop ecx
        sub ecx, $09
        mov ecx, [ecx]
        ret
@@store_uncomproc_addr:
        nop
        nop
        nop
        nop
@@store_uncomproc_addr_get:
        db $0E8
        dd $0
        pop ebx
        sub ebx, $09
        mov ebx, [ebx]
        ret
@@rc4_flush:
        pushad
        call @@store_datas_addr_get
        mov ecx, $100
        lea edi, [edx + $0155]
        xor al, al
        rep stosb
        mov [edx + $0255], $0
        mov [edx + $0259], $0
        popad
        ret
@@rc4_init:
        push ebp
        mov ebp, esp
        pushad
        call @@store_datas_addr_get
        push edx

        xor eax,eax
        mov ecx,$0F0
        mov [edx + $0255],eax
        mov [edx + $0259],eax
        lea esi, [edx + $0155]

        mov edx,$0fffefdfc
        mov eax,$0fbfaf9f8
        mov ebx,$0f7f6f5f4
        mov edi,$0f3f2f1f0
@@l014:
        mov dword ptr ds:[ecx+esi+$0c],edx
        mov dword ptr ds:[ecx+esi+$8],eax
        mov dword ptr ds:[ecx+esi+$4],ebx
        mov dword ptr ds:[ecx+esi],edi
        sub edx,$10101010
        sub eax,$10101010
        sub ebx,$10101010
        sub edi,$10101010
        sub ecx,$10
        jns @@l014
        xor edx,edx
        xor ecx,ecx
        mov esi,[ebp + $8]
        xor ebx,ebx
        mov edi,[ebp + $C]
@@l029:
        push edi
        mov edi, [esp+$4]
        add edi, $0155
        mov al,byte ptr [edi + ecx]
        add dl,byte ptr ds:[ebx+esi]
        add dl,al
        mov ah,byte ptr [edi + edx]
        inc ebx
        mov byte ptr [edi + edx],al
        mov byte ptr [edi + ecx],ah
        pop edi
        cmp ebx,edi
        jnb @@l041
        inc cl
        jnz @@l029
        jmp @@l044
@@l041:
        xor ebx,ebx
        inc cl
        jnz @@l029
@@l044:
        pop edx
        popad
        leave
        ret
@@rc4_crypt:
        push ebp
        mov ebp, esp
        pushad
        call @@store_datas_addr_get
        mov esi, edx
        mov edi,[ebp+$8]
        mov ecx,[ebp+$C]
        mov ebx,[esi + $0259]
        mov edx,[esi + $0255]
        dec edi
        xor eax,eax
        add esi,$0155
@@l011:
        add bl,byte ptr [esi + edx + 1]
        mov al,byte ptr [esi + edx + 1]
        mov ch,byte ptr [esi + ebx]
        mov byte ptr [esi + ebx],al
        mov byte ptr [esi+ edx + 1],ch
        add al,ch
        inc edi
        mov al,byte ptr [esi + eax]
        inc dl
        xor byte ptr ds:[edi],al
        dec cl
        jnz @@l011
        sub esi, $0155
        mov [esi + $0255],edx
        mov [esi + $0259],ebx
        popad
        leave
        ret
@@end_rc4:
        push $155
        lea eax, [edx + $3A3]
        push eax
        push edx
        call @@uncrypt
        add esp, $0C
        push $146
        lea eax, [edx + $3A3]
        push eax
        add edx, $25D
        push edx
        call @@uncrypt
        add esp, $0C
        jmp @@begin_o_code
@@uncrypt:
        push ebp
        mov ebp, esp
        pushad

        xor ecx, ecx
        mov edi, [ebp + $10] //Length
        call @@rc4_flush
        mov esi, [ebp + $C] //Key
        push esi
        call @@StrLen
        add esp, $4
        push eax
        push esi
        call @@rc4_init
        add esp, $8
@@uncrypt_loop:
        mov eax, edi
        sub eax, ecx
        cmp eax, $100
        jb @@uncrypt_loop_a
        push $100
        mov eax, [ebp + $8]
        add eax, ecx
        push eax
        call @@rc4_crypt
        add esp, $8
        add ecx, $100
        jmp @@uncrypt_loop_end
@@uncrypt_loop_a:
        mov eax, edi
        sub eax, ecx
        push eax
        mov eax, [ebp + $8]
        add eax, ecx
        push eax
        call @@rc4_crypt
        add esp, $8
        mov eax, edi
        sub eax, ecx
        add ecx, eax
@@uncrypt_loop_end:
        cmp edi, ecx
        ja @@uncrypt_loop
        popad
        leave
        ret
@@end_uncrypt:
@@begin_o_code:
        call @@store_datas_addr_get
        sub esp, $14
        mov [esp], $EC0E4E8E
        mov [esp + $4], $7C0DFCAA
        mov [esp + $8], $0
        mov [esp + $0C], $0
        mov [esp + $10], edx
@@find_kernel32:
        xor eax,eax
        mov eax, fs:[eax + $30]
        test eax,eax
        js @@find_kernel32_9x
@@find_kernel32_nt:
        mov eax, [eax + $0C]
        mov esi, [eax + $1C]
        lodsd
        mov eax, [eax + $8]
        jmp @@find_kernel32_finished
@@find_kernel32_9x:
        mov eax, [eax + $34]
        lea eax, [eax + $7C]
        mov eax, [eax + $3C]
@@find_kernel32_finished:
        mov [esp + $0C], eax
        jmp @@begin_func_seek_a
@@begin_func_seek:
        add [esp + $8], $1
@@begin_func_seek_a:
        mov ebp, [esp + $0C]
        mov eax, [ebp + $3c]
        mov edi, [ebp + eax + $78]
	add edi, ebp
	mov ecx, [edi + $18]
	mov ebx, [edi + $20]
	add ebx, ebp
@@find_function_loop:
  	jecxz @@find_function_finished
        dec ecx
        mov esi, [ebx + ecx * 4]
        add esi, ebp
@@compute_hash:
        xor eax, eax
	cdq
	cld
@@compute_hash_again:
  	lodsb
	test al, al
        jz @@compute_hash_finished
	ror edx, $0D
	add edx, eax
	jmp @@compute_hash_again
@@compute_hash_finished:
@@find_function_compare:
        mov eax, [esp + $8]
        cmp edx, [esp + eax * $4]
        jnz @@find_function_loop
        mov ebx, [edi + $24]
	add ebx, ebp
	mov cx, [ebx + $2 * ecx]
	mov ebx, [edi + $1c]
	add ebx, ebp
	mov eax, [ebx + $4 * ecx]
	add eax, ebp
        mov edx, [esp + $10]
        cmp [esp + $8], 0
        jnz @@GetGPA
        mov [edx + $027B], eax
        jmp @@find_function_finished
@@GetGPA:
        mov [edx + $028E], eax
@@find_function_finished:
        cmp [esp + $8], 1
        jnz @@begin_func_seek

        mov eax, [esp + $0C]
        mov [edx + $026A], eax
        add esp, $14

        lea ecx, [edx + $025D] //For Safety ReGet Kernel32.dll Handle
        push ecx
        call [edx + $027B]
        call @@store_datas_addr_get
        mov [edx + $026A], eax

        lea ecx, [edx + $0292] //Get GlobalFree
        push ecx
        push [edx + $026A]
        call [edx + $028E]
        call @@store_datas_addr_get
        mov [edx + $029D], eax

        lea ecx, [edx + $02A1] //Get GlobalAlloc
        push ecx
        push [edx + $026A]
        call [edx + $028E]
        call @@store_datas_addr_get
        mov [edx + $02AD], eax

        lea ecx, [edx + $02B1] //Get GetModuleHandleA
        push ecx
        push [edx + $026A]
        call [edx + $028E]
        call @@store_datas_addr_get
        mov [edx + $02C2], eax

        lea ecx, [edx + $02C6] //Get ExitProcess
        push ecx
        push [edx + $026A]
        call [edx + $028E]
        call @@store_datas_addr_get
        mov [edx + $02D2], eax

        lea ecx, [edx + $02D6] //Get User32.dll Handle
        push ecx
        call [edx + $027B]
        call @@store_datas_addr_get
        mov [edx + $02E1], eax

        lea ecx, [edx + $02E5] //Get MessageBoxA
        push ecx
        push [edx + $02E1]
        call [edx + $028E]
        call @@store_datas_addr_get
        mov [edx + $02F1], eax

        lea ecx, [edx + $02F5] //Get SendMessageA
        push ecx
        push [edx + $02E1]
        call [edx + $028E]
        call @@store_datas_addr_get
        mov [edx + $0302], eax

        lea ecx, [edx + $0306] //Get DialogBoxIndirectParamA
        push ecx
        push [edx + $02E1]
        call [edx + $028E]
        call @@store_datas_addr_get
        mov [edx + $031E], eax

        lea ecx, [edx + $0322] //Get CreateWindowExA
        push ecx
        push [edx + $02E1]
        call [edx + $028E]
        call @@store_datas_addr_get
        mov [edx + $0332], eax

        lea ecx, [edx + $0336] //Get EndDialog
        push ecx
        push [edx + $02E1]
        call [edx + $028E]
        call @@store_datas_addr_get
        mov [edx + $0340], eax

        lea ecx, [edx + $0344] //GetWindowTextLengthA
        push ecx
        push [edx + $02E1]
        call [edx + $028E]
        call @@store_datas_addr_get
        mov [edx + $0359], eax

        lea ecx, [edx + $03DC] //ShowWindow
        push ecx
        push [edx + $02E1]
        call [edx + $028E]
        call @@store_datas_addr_get
        mov [edx + $03E0], eax

        lea ecx, [edx + $035D] //Get Comctl32.dll Handle
        push ecx
        call [edx + $027B]
        call @@store_datas_addr_get
        mov [edx + $036A], eax

        lea ecx, [edx + $036E] //Get InitCommonControls
        push ecx
        push [edx + $036A]
        call [edx + $028E]
        call @@store_datas_addr_get
        mov [edx + $0381], eax

        lea ecx, [edx + $0385] //Get Gdi32.dll Handle
        push ecx
        call [edx + $027B]
        call @@store_datas_addr_get
        mov [edx + $038F], eax

        lea ecx, [edx + $0393] //Get CreateFontA
        push ecx
        push [edx + $038F]
        call [edx + $028E]
        call @@store_datas_addr_get
        mov [edx + $039F], eax

        CALL [edx + $0381]
        call @@store_datas_addr_get
        PUSH 0
        CALL [edx + $02C2]
        call @@store_datas_addr_get
        MOV [edx + $000],EAX
        PUSH $400
        PUSH $40
        CALL [edx + $02AD]
        call @@store_datas_addr_get
        PUSH EAX
        MOV DWORD PTR DS:[EAX],$10C80880
        MOV DWORD PTR DS:[EAX+$4],$1
        MOV DWORD PTR DS:[EAX+$0A],$0
        MOV DWORD PTR DS:[EAX+$0C],$0
        MOV DWORD PTR DS:[EAX+$0E],$7D
        MOV DWORD PTR DS:[EAX+$10],$16
        PUSH 0
        db $E8
        dd $0
        pop ecx
        add ecx, $28
        push ecx
        PUSH 0
        PUSH EAX
        PUSH [edx + $000]
        CALL [edx + $031E]
        call @@store_datas_addr_get
        CALL [edx + $029D]
        call @@store_datas_addr_get

        {cmp eax, $D0C0DE}

        PUSH 0
        CALL [edx + $02D2]
@@DialogBoxProc:
        PUSH EBP
        MOV EBP,ESP
        MOV EAX,DWORD PTR SS:[EBP+$C]
        CMP EAX,$110 //Is WM_INITDIALOG ??
        JNZ @@Check_Cmd

        call @@store_datas_addr_get

        lea ecx, [edx + $0038]
        push ecx
        PUSH $0
        PUSH $0
        PUSH $0
        PUSH $0
        PUSH $1
        PUSH $0
        PUSH $0
        PUSH $0
        PUSH $0
        PUSH $0
        PUSH $0
        PUSH $0
        PUSH $0E
        CALL [edx + $039F]
        call @@store_datas_addr_get
        MOV [edx + $0017],EAX

        lea ecx, [edx + $0004]
        PUSH ecx
        PUSH $0
        PUSH $0C
        PUSH DWORD PTR SS:[EBP+$8]
        CALL [edx + $0302]
        call @@store_datas_addr_get

        PUSH $0
        PUSH DWORD PTR SS:[EBP+$8]
        PUSH $0
        PUSH DWORD PTR SS:[EBP+$8]
        PUSH $14
        PUSH $0FA
        PUSH $18
        PUSH $0
        PUSH $50018000
        lea ecx, [edx + $0023]
        push ecx
        lea ecx, [edx + $002C]
        push ecx
        PUSH $0
        CALL [edx + $0332]
        call @@store_datas_addr_get
        MOV [edx + $001F],EAX

        PUSH $1
        PUSH [edx + $0017]
        PUSH $30
        PUSH [edx + $001F]
        CALL [edx + $0302]
        call @@store_datas_addr_get

        PUSH $0
        PUSH DWORD PTR SS:[EBP+$8]
        PUSH $0
        PUSH DWORD PTR SS:[EBP+$8]
        PUSH $14
        PUSH $0FA
        PUSH $1
        PUSH $0
        PUSH $50010020
        PUSH $0
        lea ecx, [edx + $0033]
        PUSH ecx
        PUSH $200
        CALL [edx + $0332]
        call @@store_datas_addr_get
        MOV [edx + $001B],EAX

        PUSH $1
        PUSH [edx + $0017]
        PUSH $30
        PUSH [edx + $001B]
        CALL [edx + $0302]
        call @@store_datas_addr_get

        PUSH $0
        PUSH $0E0
        PUSH $0C5
        lea ecx, [edx + $001B]
        push ecx
        CALL [edx + $0302]
        call @@store_datas_addr_get

        jmp @@GoTrough
@@Check_Cmd:
        cmp eax,$111 //Is WM_COMMAND ??
	jnz @@Check_Close
                    //CMD STUFF
        call @@store_datas_addr_get

        mov eax, [ebp+$10]
	cmp eax, $0
	jnz @@GoTrough

	push [edx + $001B]
	call [edx + $0359]
        call @@store_datas_addr_get
	cmp  eax, 0
	je   @@GoTrough

        lea eax, [edx + $003F]
	push eax
	push 255
	push $0D
	push [edx + $001B]
	call [edx + $0302]
        call @@store_datas_addr_get
	mov [edx + $013F], eax

        push 8
        lea eax, [edx + $003F]
        push eax
        lea eax, [edx + $0143]
        push eax
        call @@uncrypt
        add esp, $0C

        cld
        lea edi, [edx + $0143]
        lea esi, [edx + $014C]
        mov ecx, 8
        rep cmpsb
        jne @@BadPassW
        call @@store_secdatas_addr_get
@@uncrypt_sections:
        cmp [ecx], 0
        je @@uncrypt_sections_end
        push [ecx + $4]
        lea eax, [edx + $03F]
        push eax
        push [ecx]
        call @@uncrypt
        add esp, $0C
        add ecx, $0C
        jmp @@uncrypt_sections
@@uncrypt_sections_end:
        call @@store_datas_addr_get
        push $4
        lea eax, [edx + $03F]
        push eax
        lea eax, [edx + $03D8]
        push eax
        call @@uncrypt

        call @@store_datas_addr_get
        PUSH DWORD PTR SS:[EBP+$8]
        push edx
        call @@store_uncomproc_addr_get
        call ebx

        mov eax, $D0C0DE
        jmp @@GoTroughSuper
@@Check_Close:
        cmp eax,$10
	jnz @@GoTrough
        call @@store_datas_addr_get
	push 0
	push DWORD PTR SS:[EBP+$8]
	call [edx + $0340]
@@BadPassW:
        call @@store_datas_addr_get
        push $BADC0DE
        call [edx + $02D2]
@@GoTrough:
	mov eax, $0
@@GoTroughSuper:
        leave
        ret $10
@@StrLen:
        push ebp            //Utilisation de rep scasb pourrait etre trop lente
        mov ebp, esp
        push ecx
        push edi
        xor eax, eax
        xor ecx, ecx
        mov edi, [ebp + $8]
        test edi, edi
        je @@StrLen_loop_end
@@StrLen_loop:
        mov cl, byte ptr [edi]
        cmp cl, $0
        je @@StrLen_loop_end
        inc edi
        inc eax
        jmp @@StrLen_loop
@@StrLen_loop_end:
        pop edi
        pop ecx
        leave
        ret

        INC EBP  //'E'
        POP EAX  //'X'
        INC EBP  //'E'
        PUSH EBX //'S'
        DEC EAX  //'H'
        DEC ECX  //'I'
        INC EBP  //'E'
        DEC ESP  //'L'
        INC ESP  //'D'
        INC EBP  //'E'
        DEC ESI  //'N'
        INC ESP  //'D'
end;
end;

{procedure Protect(); CDecl;
begin
Asm

end;
end;}

procedure InitDatas(var Datas : PTData; Key: PChar; COep : Dword);
var DatasCryptKey : PChar;
begin
     DatasCryptKey := 'OTFEOSo1Qy0pO1U4VzFERUwsRFFQLVMlIixXQFkxREk5KlBgYA=='; //B64(UUE(XXE(EXESHIELD_RC4_KEY)))
     RC4Init(Dword(Key), Length(Key));

     Datas.hInst := 0;
     CopyMemory(@Datas.WndName, PChar('ExeShield Password'), 18);
     Datas.WndName[18] := 0;
     Datas.hFont := 0;
     Datas.hEdit := 0;
     Datas.hBtn := 0;
     CopyMemory(@Datas.btn_txt, PChar('Continue'), 8);
     Datas.btn_txt[8] := 0;
     CopyMemory(@Datas.cl_btn, PChar('BUTTON'), 6);
     Datas.cl_btn[6] := 0;
     CopyMemory(@Datas.cl_edit, PChar('EDIT'), 4);
     Datas.cl_edit[4] := 0;
     CopyMemory(@Datas.Font, PChar('Tahoma'), 6);
     Datas.Font[6] := 0;
     ZeroMemory(@Datas.PassW, 256);
     Datas.PassWLen := 0;

     CopyMemory(@Datas.CyCookie, PChar('S_UNRC4D'), 8);
     Datas.CyCookie[8] := 0;
     RC4C(Dword(@Datas.CyCookie), 8);
     CopyMemory(@Datas.Cookie, PChar('S_UNRC4D'), 8);
     ZeroMemory(@Datas.rc4_key, 256);
     Datas.rc4_x := 0;
     Datas.rc4_y := 0;

     CopyMemory(@Datas.Kernel32Name, PChar('kernel32.dll'), 12);
     Datas.Kernel32Name[12] := 0;
     CopyMemory(@Datas.LoadLibraryAName, PChar('LoadLibraryA'), 12);
     Datas.LoadLibraryAName[12] := 0;
     Datas.LoadLibraryAHandle := 0;
     CopyMemory(@Datas.GetProcAddressName, PChar('GetProcAddress'), 14);
     Datas.GetProcAddressName[14] := 0;
     Datas.GetProcAddressHandle := 0;
     CopyMemory(@Datas.GlobalFreeName, PChar('GlobalFree'), 10);
     Datas.GlobalFreeName[10] := 0;
     Datas.GlobalFreeHandle := 0;
     CopyMemory(@Datas.GlobalAllocName, PChar('GlobalAlloc'), 11);
     Datas.GlobalAllocName[11] := 0;
     Datas.GlobalAllocHandle := 0;
     CopyMemory(@Datas.GetModuleHandleAName, PChar('GetModuleHandleA'), 16);
     Datas.GetModuleHandleAName[16] := 0;
     Datas.GetModuleHandleAHandle := 0;
     CopyMemory(@Datas.ExitProcessName, PChar('ExitProcess'), 11);
     Datas.ExitProcessName[11] := 0;
     Datas.ExitProcessHandle := 0;

     CopyMemory(@Datas.User32Name, PChar('user32.dll'), 10);
     Datas.User32Name[10] := 0;
     Datas.User32Handle := 0;
     CopyMemory(@Datas.MessageBoxAName, PChar('MessageBoxA'), 11);
     Datas.MessageBoxAName[11] := 0;
     Datas.MessageBoxAHandle := 0;
     CopyMemory(@Datas.SendMessageAName, PChar('SendMessageA'), 12);
     Datas.SendMessageAName[12] := 0;
     Datas.SendMessageAHandle := 0;
     CopyMemory(@Datas.DialogBoxIndirectParamAName, PChar('DialogBoxIndirectParamA'), 23);
     Datas.DialogBoxIndirectParamAName[23] := 0;
     Datas.DialogBoxIndirectParamAHandle := 0;
     CopyMemory(@Datas.CreateWindowExAName, PChar('CreateWindowExA'), 15);
     Datas.CreateWindowExAName[15] := 0;
     Datas.CreateWindowExAHandle := 0;
     CopyMemory(@Datas.EndDialogName, PChar('EndDialog'), 9);
     Datas.EndDialogName[9] := 0;
     Datas.EndDialogHandle := 0;
     CopyMemory(@Datas.GetWindowTextLengthAName, PChar('GetWindowTextLengthA'), 20);
     Datas.GetWindowTextLengthAName[20] := 0;
     Datas.GetWindowTextLengthAHandle := 0;
     CopyMemory(@Datas.ShowWindowName, PChar('ShowWindow'), 10);
     Datas.ShowWindowName[10] := 0;
     Datas.ShowWindowHandle := 0;

     CopyMemory(@Datas.Comctl32Name, PChar('comctl32.dll'), 12);
     Datas.Comctl32Name[12] := 0;
     Datas.Comctl32Handle := 0;
     CopyMemory(@Datas.InitCommonControlsName, PChar('InitCommonControls'), 18);
     Datas.InitCommonControlsName[18] := 0;
     Datas.InitCommonControlsHandle := 0;

     CopyMemory(@Datas.Gdi32Name, PChar('gdi32.dll'), 9);
     Datas.Gdi32Name[9] := 0;
     Datas.Gdi32Handle := 0;
     CopyMemory(@Datas.CreateFontAName, PChar('CreateFontA'), 11);
     Datas.CreateFontAName[11] := 0;
     Datas.CreateFontAHandle := 0;

     CopyMemory(@Datas.DatasCryptKey, PChar('OTFEOSo1Qy0pO1U4VzFERUwsRFFQLVMlIixXQFkxREk5KlBgYA=='), 52);
     Datas.DatasCryptKey[52] := 0;

     RC4CryptBlock(Dword(Datas), $155, Dword(DatasCryptKey), Length(DatasCryptKey));
     RC4CryptBlock(Dword(Datas) + $25D, $146, Dword(DatasCryptKey), Length(DatasCryptKey));

     Datas.Oep := COep;
     RC4CryptBlock(Dword(@Datas.Oep), 4, Dword(Key), Length(Key));

     //Datas.LoadLibraryHash := $ec0e4e8e;
     //Datas.GetProcAddressHash := $ec0e4e8e;
end;

procedure SetMemo(MemoF : Pointer);
begin
FuncMemo := MemoF;
end;

procedure ComputeDatasVA(DataPatternVA : Dword);
var DefSize : TData;
    Offset : Dword;
begin
     Offset := 0;
     FuncMemo('hInst : [edx + $' + IntToHex(Offset, 3) + ']');
     DatasVA.hInst := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.hInst);
     Offset := Offset + sizeof(DefSize.hInst);
     FuncMemo('WndName : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.WndName := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.WndName);
     Offset := Offset + sizeof(DefSize.WndName);
     FuncMemo('hFont : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.hFont := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.hFont);
     Offset := Offset + sizeof(DefSize.hFont);
     FuncMemo('hEdit : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.hEdit := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.hEdit);
     Offset := Offset + sizeof(DefSize.hEdit);
     FuncMemo('hBtn : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.hBtn := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.hBtn);
     Offset := Offset + sizeof(DefSize.hBtn);
     FuncMemo('btn_txt : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.btn_txt := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.btn_txt);
     Offset := Offset + sizeof(DefSize.btn_txt);
     FuncMemo('cl_btn : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.cl_btn := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.cl_btn);
     Offset := Offset + sizeof(DefSize.cl_btn);
     FuncMemo('cl_edit : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.cl_edit := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.cl_edit);
     Offset := Offset + sizeof(DefSize.cl_edit);
     FuncMemo('Font : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.Font := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.Font);
     Offset := Offset + sizeof(DefSize.Font);
     FuncMemo('PassW : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.PassW := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.PassW);
     Offset := Offset + sizeof(DefSize.PassW);
     FuncMemo('PassWLen : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.PassWLen := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.PassWLen);
     Offset := Offset + sizeof(DefSize.PassWLen);
     FuncMemo('CyCookie : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.CyCookie := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.CyCookie);
     Offset := Offset + sizeof(DefSize.CyCookie);
     FuncMemo('Cookie : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.Cookie := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.Cookie);
     Offset := Offset + sizeof(DefSize.Cookie);
     FuncMemo('rc4_key : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.rc4_key := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.rc4_key);
     Offset := Offset + sizeof(DefSize.rc4_key);
     FuncMemo('rc4_x : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.rc4_x := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.rc4_x);
     Offset := Offset + sizeof(DefSize.rc4_x);
     FuncMemo('rc4_y : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.rc4_y := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.rc4_y);
     Offset := Offset + sizeof(DefSize.rc4_y);
     FuncMemo('Kernel32Name : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.Kernel32Name := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.Kernel32Name);
     Offset := Offset + sizeof(DefSize.Kernel32Name);
     FuncMemo('Kernel32Handle : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.Kernel32Handle := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.Kernel32Handle);
     Offset := Offset + sizeof(DefSize.Kernel32Handle);
     FuncMemo('LoadLibraryAName : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.LoadLibraryAName := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.LoadLibraryAName);
     Offset := Offset + sizeof(DefSize.LoadLibraryAName);
     FuncMemo('LoadLibraryAHandle : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.LoadLibraryAHandle := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.LoadLibraryAHandle);
     Offset := Offset + sizeof(DefSize.LoadLibraryAHandle);
     FuncMemo('GetProcAddressName : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.GetProcAddressName := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.GetProcAddressName);
     Offset := Offset + sizeof(DefSize.GetProcAddressName);
     FuncMemo('GetProcAddressHandle : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.GetProcAddressHandle := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.GetProcAddressHandle);
     Offset := Offset + sizeof(DefSize.GetProcAddressHandle);
     FuncMemo('GlobalFreeName : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.GlobalFreeName := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.GlobalFreeName);
     Offset := Offset + sizeof(DefSize.GlobalFreeName);
     FuncMemo('GlobalFreeHandle : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.GlobalFreeName := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.GlobalFreeHandle);
     Offset := Offset + sizeof(DefSize.GlobalFreeHandle);
     FuncMemo('GlobalAllocName : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.GlobalAllocName := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.GlobalAllocName);
     Offset := Offset + sizeof(DefSize.GlobalAllocName);
     FuncMemo('GlobalAllocHandle : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.GlobalAllocHandle := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.GlobalAllocHandle);
     Offset := Offset + sizeof(DefSize.GlobalAllocHandle);
     FuncMemo('GetModuleHandleAName : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.GetModuleHandleAName := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.GetModuleHandleAName);
     Offset := Offset + sizeof(DefSize.GetModuleHandleAName);
     FuncMemo('GetModuleHandleAHandle : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.GetModuleHandleAHandle := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.GetModuleHandleAHandle);
     Offset := Offset + sizeof(DefSize.GetModuleHandleAHandle);
     FuncMemo('ExitProcessName : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.ExitProcessName := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.ExitProcessName);
     Offset := Offset + sizeof(DefSize.ExitProcessName);
     FuncMemo('ExitProcessHandle : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.ExitProcessHandle := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.ExitProcessHandle);
     Offset := Offset + sizeof(DefSize.ExitProcessHandle);
     FuncMemo('User32Name : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.User32Name := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.User32Name);
     Offset := Offset + sizeof(DefSize.User32Name);
     FuncMemo('User32Handle : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.User32Handle := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.User32Handle);
     Offset := Offset + sizeof(DefSize.User32Handle);
     FuncMemo('MessageBoxAName : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.MessageBoxAName := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.MessageBoxAName);
     Offset := Offset + sizeof(DefSize.MessageBoxAName);
     FuncMemo('MessageBoxAHandle : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.MessageBoxAHandle := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.MessageBoxAHandle);
     Offset := Offset + sizeof(DefSize.MessageBoxAHandle);
     FuncMemo('SendMessageAName : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.SendMessageAName := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.SendMessageAName);
     Offset := Offset + sizeof(DefSize.SendMessageAName);
     FuncMemo('SendMessageAHandle : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.SendMessageAHandle := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.SendMessageAHandle);
     Offset := Offset + sizeof(DefSize.SendMessageAHandle);
     FuncMemo('DialogBoxIndirectParamAName : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.DialogBoxIndirectParamAName := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.DialogBoxIndirectParamAName);
     Offset := Offset + sizeof(DefSize.DialogBoxIndirectParamAName);
     FuncMemo('DialogBoxIndirectParamAHandle : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.DialogBoxIndirectParamAHandle := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.DialogBoxIndirectParamAHandle);
     Offset := Offset + sizeof(DefSize.DialogBoxIndirectParamAHandle);
     FuncMemo('CreateWindowExAName : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.CreateWindowExAName := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.CreateWindowExAName);
     Offset := Offset + sizeof(DefSize.CreateWindowExAName);
     FuncMemo('CreateWindowExAHandle : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.CreateWindowExAHandle := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.CreateWindowExAHandle);
     Offset := Offset + sizeof(DefSize.CreateWindowExAHandle);
     FuncMemo('EndDialogName : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.EndDialogName := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.EndDialogName);
     Offset := Offset + sizeof(DefSize.EndDialogName);
     FuncMemo('EndDialogHandle : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.EndDialogHandle := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.EndDialogHandle);
     Offset := Offset + sizeof(DefSize.EndDialogHandle);
     FuncMemo('GetWindowTextLengthAName : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.GetWindowTextLengthAName := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.GetWindowTextLengthAName);
     Offset := Offset + sizeof(DefSize.GetWindowTextLengthAName);
     FuncMemo('GetWindowTextLengthAHandle : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.GetWindowTextLengthAHandle := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.GetWindowTextLengthAHandle);
     Offset := Offset + sizeof(DefSize.GetWindowTextLengthAHandle);
     FuncMemo('Comctl32Name : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.Comctl32Name := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.Comctl32Name);
     Offset := Offset + sizeof(DefSize.Comctl32Name);
     FuncMemo('Comctl32Handle : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.Comctl32Handle := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.Comctl32Handle);
     Offset := Offset + sizeof(DefSize.Comctl32Handle);
     FuncMemo('InitCommonControlsName : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.InitCommonControlsName := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.InitCommonControlsName);
     Offset := Offset + sizeof(DefSize.InitCommonControlsName);
     FuncMemo('InitCommonControlsHandle : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.InitCommonControlsHandle := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.InitCommonControlsHandle);
     Offset := Offset + sizeof(DefSize.InitCommonControlsHandle);
     FuncMemo('Gdi32Name : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.Gdi32Name := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.Gdi32Name);
     Offset := Offset + sizeof(DefSize.Gdi32Name);
     FuncMemo('Gdi32Handle : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.Gdi32Handle := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.Gdi32Handle);
     Offset := Offset + sizeof(DefSize.Gdi32Handle);
     FuncMemo('CreateFontAName : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.CreateFontAName := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.CreateFontAName);
     Offset := Offset + sizeof(DefSize.CreateFontAName);
     FuncMemo('CreateFontAHandle : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.CreateFontAHandle := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.CreateFontAHandle);
     Offset := Offset + sizeof(DefSize.CreateFontAHandle);
     FuncMemo('DatasCryptKey : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.Oep := DataPatternVA;
     DataPatternVA := DataPatternVA + sizeof(DefSize.DatasCryptKey);
     Offset := Offset + sizeof(DefSize.DatasCryptKey);
     FuncMemo('Oep : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.ShowWindowName := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.ShowWindowName);
     Offset := Offset + sizeof(DefSize.Oep);
     FuncMemo('ShowWindowName : [edx + $' + IntToHex(Offset, 4) + ']');
     DatasVA.ShowWindowHandle := DataPatternVA;
     DataPatternVa := DataPatternVA + sizeof(DefSize.ShowWindowName);
     Offset := Offset + sizeof(DefSize.ShowWindowHandle);
     FuncMemo('ShowWindowHandle : [edx + $' + IntToHex(Offset, 4) + ']');
end;


function SizeOfCode(Func: Integer): Dword;
var Proc, Size : Dword;
    Buffer : PChar;
begin
     Size := 0;
     Buffer := AllocMem(13);
     if (Func = 0) then Proc := Dword(@AsmUnCompressor)
     else if (Func = 1) then Proc := Dword(@UnCompressorCaller)
     else Proc := Dword(@MainLoader);
     repeat
           CopyMemory(Buffer, Pointer(Proc), 12);
           Inc(Size);
           Inc(Proc);
     until (Buffer = 'EXESHIELDEND');
     Result := Size - 1;
end;

function InjectLoader(WMemFile: TMemoryStream; ImageBase, OEP, LoaderSection, LoaderSectionVA, BiggestRawSize: Dword; SectionsData: array of TPackedSection; Key: PChar): Dword;
var Proc, SizeOfData, InitialOffset, UnCompressorOffset : Dword;
    OldPos : Int64;
    Buffer : PChar;
    i : Integer;
    SectionData : PTPackedSection;
    Instruction : PTInstructions;
    Datas : PTData;
begin
     InitialOffset := LoaderSection;
     UnCompressorSize := SizeOfCode(0);
     UnCompressorCallerSize := SizeOfCode(1);
     MainLoaderSize := SizeOfCode(2);

     i := 1;
     SizeOfData := 0;
     while (SectionsData[i].VirtualAddress <> 0) do
     begin
          if (SectionsData[i].VirtualAddress <> $BADC0DE) then
          begin
               SectionData := PTPackedSection(Pointer(Dword(WMemFile.Memory) + LoaderSection));
               SectionData.VirtualAddress := SectionsData[i].VirtualAddress;
               SectionData.Size := SectionsData[i].Size;
               SectionData.PackedSize := SectionsData[i].PackedSize;
               LoaderSection := LoaderSection + (3 * sizeof(Dword));
               SizeOfData := SizeOfData + (3 * sizeof(Dword));
          end;
          Inc(i);
     end;

     SectionData := PTPackedSection(Pointer(Dword(WMemFile.Memory) + LoaderSection));
     SectionData.VirtualAddress := 0;
     LoaderSection := LoaderSection + sizeof(Dword);
     SizeOfData := SizeOfData + sizeof(Dword);

     Proc := Dword(@AsmUnCompressor);
     Buffer := AllocMem(UnCompressorSize);
     CopyMemory(Buffer, Pointer(Proc), UnCompressorSize);
     OldPos := WMemFile.Position;
     WMemFile.Seek(LoaderSection, soFromBeginning);
     WMemFile.WriteBuffer(Buffer^, UnCompressorSize);
     WMemFile.Seek(OldPos, soFromBeginning);
     FreeMem(Buffer);

     LoaderSection := LoaderSection + UnCompressorSize;
     UnCompressorOffset := LoaderSection - InitialOffset;

     Instruction := PTInstructions(Pointer(Dword(WMemFile.Memory) + LoaderSection));
     Instruction.Instruction := $BF;
     Instruction.Address := LoaderSectionVA + SizeOfData;
     LoaderSection := LoaderSection + 5;
     Instruction := PTinstructions(Pointer(Dword(WMemFile.Memory) + LoaderSection));
     Instruction.Instruction := $BA;
     Instruction.Address := LoaderSectionVA;
     LoaderSection := LoaderSection + 5;
     Instruction := PTInstructions(Pointer(Dword(WMemFile.Memory) + LoaderSection));
     Instruction.Instruction := $BE;
     Instruction.Address := LoaderSectionVA + $1000;
     LoaderSection := LoaderSection + 5;

     {Instruction := PTInstructions(Pointer(Dword(WMemFile.Memory) + LoaderSection));
     Instruction.Instruction := $BB;
     Instruction.Address := (ImageBase + OEP) xor $00071189;
     LoaderSection := LoaderSection + 5;}

     Proc := Dword(@UnCompressorCaller);
     Buffer := AllocMem(UnCompressorCallerSize);
     CopyMemory(Buffer, Pointer(Proc), UnCompressorCallerSize);
     OldPos := WMemFile.Position;
     WMemFile.Seek(LoaderSection, soFromBeginning);
     WMemFile.WriteBuffer(Buffer^, UnCompressorCallerSize);
     WMemFile.Seek(OldPos, soFromBeginning);
     FreeMem(Buffer);

     {Instruction := PTInstructions(Pointer(Dword(WMemFile.Memory) + LoaderSection + UnCompressorCallerSize));
     Instruction.Instruction := $FF;
     Instruction := PTInstructions(Pointer(Dword(WMemFile.Memory) + LoaderSection + UnCompressorCallerSize + 1));
     Instruction.Instruction := $25;
     Instruction.Address := LoaderSectionVA + $1000;}

     LoaderSection := LoaderSection + UnCompressorCallerSize;

     Datas := PTData(Pointer(Dword(WMemFile.Memory) + LoaderSection));
     InitDatas(Datas, Key, (ImageBase + OEP) xor $00071189);
     ComputeDatasVA(LoaderSectionVA + (LoaderSection - InitialOffset));
     LoaderSection := LoaderSection + sizeof(TData);

     Result := (LoaderSectionVa - ImageBase) + (LoaderSection - InitialOffset);

     Instruction := PTInstructions(Pointer(Dword(WMemFile.Memory) + LoaderSection));
     Instruction.Instruction := $BA;
     Instruction.Address := LoaderSectionVA + ((LoaderSection - InitialOffset) - sizeof(TData));
     LoaderSection := LoaderSection + 5;
     Instruction := PTInstructions(Pointer(Dword(WMemFile.Memory) + LoaderSection));
     Instruction.Instruction := $B9;
     Instruction.Address := LoaderSectionVA;
     LoaderSection := LoaderSection + 5;
     Instruction := PTInstructions(Pointer(Dword(WMemFile.Memory) + LoaderSection));
     Instruction.Instruction := $BB;
     Instruction.Address := LoaderSectionVA + UnCompressorOffset;
     LoaderSection := LoaderSection + 5;

     Proc := Dword(@MainLoader);
     Buffer := AllocMem(MainLoaderSize);
     CopyMemory(Buffer, Pointer(Proc), MainLoaderSize);
     OldPos := WMemFile.Position;
     WMemFile.Seek(LoaderSection, soFromBeginning);
     WMemFile.WriteBuffer(Buffer^, MainLoaderSize);
     WMemFile.Seek(OldPos, soFromBeginning);
     FreeMem(Buffer);
end;
end.
