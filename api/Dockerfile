FROM node:18-alpine

WORKDIR /app

# Copy package files first (for better caching)
COPY package*.json ./

# Install ALL dependencies (including dev for now)
RUN npm ci

# Copy application code
COPY . .

EXPOSE 3001

CMD ["npm", "start"]