
#This function basically converts key,nonce and everything to 32*4 bit words.
def bytes_to_words(byte):
    words=[]
    for i in range(0,len(byte),4):
        word=byte[i]|(byte[i+1]<<8)|(byte[i+2]<<16)|(byte[i+3]<<24)
        words.append(word)
    
    return words

#This function rotates left a number of 32 bits by n bits:-

def rotate_left(x,n):
    n=n%32
    return ((x<<n)|(x>>(32-n)))& 0xFFFFFFFF

#unpad the decrypted text
def unpad(data: bytes)->bytes:
    i=data.rfind(b'\x80')
    if i== -1:
        return data
    return data[:i]


#now we will implement the initialize state function,basically we will use Nonce to have unique initialized state 
#everytime

#adds a padding at last to make the number of bytes as multiple of 4
def pad(data:bytes)->bytes:
    pad_len=len(data)%4
    if pad_len==0:
        return data
    
    return data + b'\x80' + b'\x00'*(pad_len-1)

def state_init(key,nonce):
    key_words=bytes_to_words(key)
    nonce_words=bytes_to_words(nonce)

    state=[nonce_words[0],nonce_words[1],nonce_words[2],0]

    permutation(state,key_words,1024)

    return state,key_words

#changing the state 1024 times each time using one key word
def permutation(state,key_words,rounds=1024):
    for i in range(rounds):
        state_update(state,key_words[i%4])

def state_update(state,key_word):
    s0,s1,s2,s3=state

    feedback=(
        s0^
        rotate_left(s1,1)^
        rotate_left(s2,2)^
        (rotate_left(s3,8)&rotate_left(s3,13))^
        key_word
    )
    state[0]=s1
    state[1]=s2
    state[2]=s3
    state[3]=feedback

def permutation(state,key_words,rounds=1024):
    for i in range(rounds):
        state_update(state,key_words[i%4])


#Encryption of the Plain-Text:

def encryption(state,plaintext:bytes,key_words):
    plaintext=pad(plaintext)
    ciphertext=bytearray()

    state[1]^=0x02

    for i in range(0,len(plaintext),4):
        p=int.from_bytes(plaintext[i:i+4],"little")
        c=state[0]^p
        ciphertext+=c.to_bytes(4,"little")
        state[0]=c
        permutation(state,key_words)
    
    return bytes(ciphertext)

        
def decryption(state,ciphertext:bytes,key_words):
    plaintext=bytearray()

    state[1]^=0x02

    for  i in range(0,len(ciphertext),4):
        c=int.from_bytes(ciphertext[i:i+4],"little")
        p=state[0]^c
        plaintext+=p.to_bytes(4,"little")

        state[0]=c
        permutation(state,key_words)
    
    return unpad(bytes(plaintext))

    



#File Encryption:-

def encrypt_file(input_file,output_file,key,nonce):
    with open(input_file,"rb") as file:
        plaintext=file.read()
    
    state,key_words=state_init(key,nonce)
    ciphertext=encryption(state,plaintext,key_words)

    with open(output_file,"wb")as file:
        file.write(ciphertext)

#File Decryption:

def decrypt_file(input_file, output_file, key, nonce):
    with open(input_file,"rb") as file:
        ciphertext=file.read()

    state,key_words=state_init(key,nonce)
    plaintext = decryption(state,ciphertext,key_words)

    with open(output_file,"wb")as f:
        f.write(plaintext)

def main():
    with open("key.txt","rb")as file:
        key=file.read()
    
    with open("nonce.txt","rb") as file:
        nonce=file.read()

    if len(key)!=16 or len(nonce)!=12:
        print('check the size of nonce or key')
    
    else:
       print("Encrypting file...")
       encrypt_file("plain.txt", "cipher.bin", key, nonce)
       print("Encryption Done")
       print("Decrypting file...")
       decrypt_file("cipher.bin", "decrypted.txt", key, nonce)
       print("Decryption done")

if __name__=="__main__":
    main()
