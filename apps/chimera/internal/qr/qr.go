// SPDX-License-Identifier: Apache-2.0

// Package qr draws QR codes (ISO/IEC 18004): bytes only, error correction
// level L, versions 1 to 20, which hold up to 858 bytes.
package qr

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

var (
	eccPerBlock = [21]int{0, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28}
	eccBlocks   = [21]int{0, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8}
)

// Code is a finished QR code; Dark tells the colour of a square.
type Code struct {
	Size  int
	dark  []bool
	fixed []bool // squares of the pattern itself, which masks leave alone
}

func (c *Code) Dark(x, y int) bool { return c.dark[y*c.Size+x] }

func (c *Code) set(x, y int, dark bool) {
	c.dark[y*c.Size+x], c.fixed[y*c.Size+x] = dark, true
}

// rawBits is the number of data and correction bits that fit into a version.
func rawBits(v int) int {
	n := (16*v+128)*v + 64
	if v >= 2 {
		a := v/7 + 2
		n -= (25*a-10)*a - 55
		if v >= 7 {
			n -= 36
		}
	}
	return n
}

func dataBytes(v int) int { return rawBits(v)/8 - eccPerBlock[v]*eccBlocks[v] }

// Encode picks the smallest version that holds the data.
func Encode(data []byte) (*Code, error) { return EncodeLook(data, 0) }

// Looks is how many different pictures EncodeLook makes of the same data.
const Looks = 8

// EncodeLook draws the same data in another of the patterns that the standard
// has for this, the best first. A reader that stumbles over one picture reads
// the next.
func EncodeLook(data []byte, look int) (*Code, error) {
	version, lengthBits := 0, 8
	for v := 1; v <= 20; v++ {
		if lengthBits = 8; v >= 10 {
			lengthBits = 16
		}
		if 4+lengthBits+8*len(data) <= 8*dataBytes(v) {
			version = v
			break
		}
	}
	if version == 0 {
		return nil, errors.New("too much data for a QR code")
	}
	var bits bitWriter
	bits.add(4, 4) // bytes
	bits.add(len(data), lengthBits)
	for _, b := range data {
		bits.add(int(b), 8)
	}
	room := 8 * dataBytes(version)
	bits.add(0, min(4, room-bits.n))
	bits.add(0, (8-bits.n%8)%8)
	for pad := 0xec; bits.n < room; pad ^= 0xec ^ 0x11 {
		bits.add(pad, 8)
	}

	c := &Code{Size: version*4 + 17}
	c.dark, c.fixed = make([]bool, c.Size*c.Size), make([]bool, c.Size*c.Size)
	c.patterns(version)
	c.fill(withCorrection(version, bits.b))
	masks, penalties := [Looks]int{}, [Looks]int{}
	for mask := range Looks {
		c.mask(mask)
		c.format(mask)
		masks[mask], penalties[mask] = mask, c.penalty()
		c.mask(mask) // applying it twice removes it
	}
	slices.SortStableFunc(masks[:], func(a, b int) int { return penalties[a] - penalties[b] })
	mask := masks[look%Looks]
	c.mask(mask)
	c.format(mask)
	return c, nil
}

type bitWriter struct {
	b []byte
	n int
}

func (w *bitWriter) add(v, count int) {
	for i := count - 1; i >= 0; i-- {
		if w.n%8 == 0 {
			w.b = append(w.b, 0)
		}
		w.b[w.n/8] |= byte(v>>i&1) << (7 - w.n%8)
		w.n++
	}
}

func multiply(x, y byte) byte {
	z := 0
	for i := 7; i >= 0; i-- {
		z = z<<1 ^ z>>7*0x11d
		z ^= int(y>>i&1) * int(x)
	}
	return byte(z)
}

func correction(data []byte, degree int) []byte {
	divisor := make([]byte, degree)
	divisor[degree-1] = 1
	root := byte(1)
	for range degree {
		for j := range divisor {
			divisor[j] = multiply(divisor[j], root)
			if j+1 < degree {
				divisor[j] ^= divisor[j+1]
			}
		}
		root = multiply(root, 2)
	}
	rest := make([]byte, degree)
	for _, b := range data {
		f := b ^ rest[0]
		copy(rest, rest[1:])
		rest[degree-1] = 0
		for i, d := range divisor {
			rest[i] ^= multiply(d, f)
		}
	}
	return rest
}

// withCorrection splits the data into blocks and mixes them, so that a stain
// on the picture hurts each block only a little.
func withCorrection(v int, data []byte) []byte {
	blocks, ecc, raw := eccBlocks[v], eccPerBlock[v], rawBits(v)/8
	short, long := raw/blocks-ecc, raw%blocks // the last blocks hold one byte more
	var parts, codes [][]byte
	for i := range blocks {
		n := short
		if i >= blocks-long {
			n++
		}
		parts, codes = append(parts, data[:n]), append(codes, correction(data[:n], ecc))
		data = data[n:]
	}
	var out []byte
	for i := range short + 1 {
		for _, p := range parts {
			if i < len(p) {
				out = append(out, p[i])
			}
		}
	}
	for i := range ecc {
		for _, p := range codes {
			out = append(out, p[i])
		}
	}
	return out
}

func abs(n int) int { return max(n, -n) }

func (c *Code) patterns(v int) {
	n := c.Size
	for i := range n {
		c.set(6, i, i%2 == 0)
		c.set(i, 6, i%2 == 0)
	}
	for _, at := range [][2]int{{3, 3}, {n - 4, 3}, {3, n - 4}} {
		for dy := -4; dy <= 4; dy++ {
			for dx := -4; dx <= 4; dx++ {
				if x, y := at[0]+dx, at[1]+dy; x >= 0 && x < n && y >= 0 && y < n {
					d := max(abs(dx), abs(dy))
					c.set(x, y, d != 2 && d != 4)
				}
			}
		}
	}
	places := alignment(v)
	for i, x := range places {
		for j, y := range places {
			last := len(places) - 1
			if i == 0 && j == 0 || i == 0 && j == last || i == last && j == 0 {
				continue // the big corner squares are there
			}
			for dy := -2; dy <= 2; dy++ {
				for dx := -2; dx <= 2; dx++ {
					c.set(x+dx, y+dy, max(abs(dx), abs(dy)) != 1)
				}
			}
		}
	}
	c.format(0) // reserves the squares
	if v >= 7 {
		rest := v
		for range 12 {
			rest = rest<<1 ^ rest>>11*0x1f25
		}
		bits := v<<12 | rest
		for i := range 18 {
			dark := bits>>i&1 == 1
			c.set(n-11+i%3, i/3, dark)
			c.set(i/3, n-11+i%3, dark)
		}
	}
}

func alignment(v int) []int {
	if v == 1 {
		return nil
	}
	count := v/7 + 2
	step := (v*8 + count*3 + 5) / (count*4 - 4) * 2
	out := make([]int, count)
	out[0] = 6
	for i := 1; i < count; i++ {
		out[i] = v*4 + 10 - (count-1-i)*step
	}
	return out
}

func (c *Code) format(mask int) {
	data := 1<<3 | mask // level L
	rest := data
	for range 10 {
		rest = rest<<1 ^ rest>>9*0x537
	}
	bits := (data<<10 | rest) ^ 0x5412
	dark := func(i int) bool { return bits>>i&1 == 1 }
	n := c.Size
	for i := range 6 {
		c.set(8, i, dark(i))
	}
	c.set(8, 7, dark(6))
	c.set(8, 8, dark(7))
	c.set(7, 8, dark(8))
	for i := 9; i < 15; i++ {
		c.set(14-i, 8, dark(i))
	}
	for i := range 8 {
		c.set(n-1-i, 8, dark(i))
	}
	for i := 8; i < 15; i++ {
		c.set(8, n-15+i, dark(i))
	}
	c.set(8, n-8, true)
}

// fill lays the bits down in two-square columns, up and down from the right.
func (c *Code) fill(data []byte) {
	n, i := c.Size, 0
	for right := n - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		for step := range n {
			for j := range 2 {
				x, y := right-j, step
				if (right+1)&2 == 0 {
					y = n - 1 - step
				}
				if !c.fixed[y*n+x] && i < 8*len(data) {
					c.dark[y*n+x] = data[i/8]>>(7-i%8)&1 == 1
					i++
				}
			}
		}
	}
}

func (c *Code) mask(m int) {
	for y := range c.Size {
		for x := range c.Size {
			var flip bool
			switch m {
			case 0:
				flip = (x+y)%2 == 0
			case 1:
				flip = y%2 == 0
			case 2:
				flip = x%3 == 0
			case 3:
				flip = (x+y)%3 == 0
			case 4:
				flip = (x/3+y/2)%2 == 0
			case 5:
				flip = x*y%2+x*y%3 == 0
			case 6:
				flip = (x*y%2+x*y%3)%2 == 0
			case 7:
				flip = ((x+y)%2+x*y%3)%2 == 0
			}
			if flip && !c.fixed[y*c.Size+x] {
				c.dark[y*c.Size+x] = !c.dark[y*c.Size+x]
			}
		}
	}
}

// penalty is low for pictures that are easy to read: no long lines, no big
// areas, nothing that looks like a corner square, as much dark as light.
func (c *Code) penalty() int {
	n, p, dark := c.Size, 0, 0
	line := func(at func(int) bool) {
		run := 0
		var pattern int
		for i := range n {
			if i > 0 && at(i) == at(i-1) {
				run++
			} else {
				run = 1
			}
			if run == 5 {
				p += 3
			} else if run > 5 {
				p++
			}
			pattern = pattern << 1 & 0x7ff
			if at(i) {
				pattern |= 1
			}
			if i >= 10 && (pattern == 0x5d || pattern == 0x5d0) {
				p += 40
			}
		}
	}
	for i := range n {
		line(func(j int) bool { return c.Dark(j, i) })
		line(func(j int) bool { return c.Dark(i, j) })
	}
	for y := range n {
		for x := range n {
			if c.Dark(x, y) {
				dark++
			}
			if x > 0 && y > 0 && c.Dark(x, y) == c.Dark(x-1, y) && c.Dark(x, y) == c.Dark(x, y-1) && c.Dark(x, y) == c.Dark(x-1, y-1) {
				p += 3
			}
		}
	}
	return p + abs(dark*20-n*n*10)/(n*n)*10
}

// SVGPath draws the dark squares, one unit each.
func (c *Code) SVGPath() string {
	var b strings.Builder
	for y := range c.Size {
		for x := 0; x < c.Size; x++ {
			if !c.Dark(x, y) {
				continue
			}
			start := x
			for x+1 < c.Size && c.Dark(x+1, y) {
				x++
			}
			fmt.Fprintf(&b, "M%d %dh%dv1h-%dz", start, y, x+1-start, x+1-start)
		}
	}
	return b.String()
}
