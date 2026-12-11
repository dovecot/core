#ifndef HEX_BINARY_H
#define HEX_BINARY_H

/* Convert binary to hex digits allocating return value from data stack */
const char *binary_to_hex(const unsigned char *data, size_t size);
const char *binary_to_hex_ucase(const unsigned char *data, size_t size);

void binary_to_hex_append(string_t *dest, const unsigned char *data,
			  size_t size);

/* Convert hex to binary. data and dest may point to same value under the
   conditions of hex_to_binary_n(). Returns 0 if all ok, -1 if data is
   invalid. Odd-length data appends nothing to dest. */
int hex_to_binary(const char *data, buffer_t *dest);
/* Same as hex_to_binary(), but the input is size bytes long and doesn't need
   to be NUL-terminated. Returns -1 if size is odd, and then nothing is
   appended to dest. Returns -1 if a digit is invalid, and then dest holds the
   bytes decoded before it. The bytes are appended at dest->used. data may
   point into the data of dest itself if it starts at an offset of at least
   dest->used: the byte for the digits i and i+1 is written at
   dest->used + i/2 after both were read. dest must then have room for size/2
   more bytes, because growing it reallocates the input. */
int hex_to_binary_n(const void *data, size_t size, buffer_t *dest);

#endif
